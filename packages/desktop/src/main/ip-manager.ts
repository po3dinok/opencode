import * as nodeNet from "node:net"
import * as nodeHttp from "node:http"
import * as nodeHttps from "node:https"
import * as nodeTls from "node:tls"
import type { IpChangeResult, IpPlatform, IpState } from "@opencode-ai/app/ip/types"

export type { IpChangeResult, IpPlatform, IpState } from "@opencode-ai/app/ip/types"

/**
 * IP rotation (Tor NEWNYM) для OpenCode Desktop.
 *
 * Вся логика живёт в main process (доступ: TCP-сокет в Tor control, рестарт sidecar).
 * Renderer получает состояние через IPC (см. ipc.ts / preload) и рисует виджет.
 *
 * Ключевые принципы:
 * - фича активна ТОЛЬКО если приложение запущено с HTTP(S)_PROXY на Tor (иначе server
 *   ходит напрямую и NEWNYM не сбрасывает лимит);
 * - cooldown между ротациями + лимит в час — защита от цикла «лимит → смена → лимит»;
 * - пароль Tor из env TOR_PASSWORD (default для совместимости с ботом — opencode123);
 * - после успешной ротации — мягкий рестарт sidecar (deps.restartServer) на том же
 *   порту/пароле: окно не закрывается, renderer переживает обрыв через SSE reconnect,
 *   история сессии остаётся (как в боте /id). Fallback при невозможности — deps.relaunch.
 */

export type IpManagerDeps = {
  /**
   * Мягкий рестарт сервера (killSidecar + spawnLocalServer на том же порту/пароле).
   * Возвращает true при успехе. false — нужен fallback (relaunch), например для v2 sidecar.
   */
  restartServer: () => Promise<boolean>
  /** Полный перезапуск приложения — fallback, если мягкий рестарт невозможен или провалился. */
  relaunch: () => void
  logger: {
    info: (message: string, meta?: unknown) => void
    warn: (message: string, meta?: unknown) => void
    error: (message: string, meta?: unknown) => void
  }
  /** Override для тестов: получить текст ответа по URL (default: electronNet.fetch) */
  fetchText?: (url: string) => Promise<string>
  /**
   * Override для тестов: закрыть все HTTP-соединения Chromium network stack
   * (default: session.defaultSession.closeAllConnections()).
   * Обязателен ПОСЛЕ NEWNYM: иначе fetch переиспользует keep-alive соединение
   * старой Tor-цепи и возвращает прежний IP.
   */
  closeConnections?: () => Promise<void>
  /** Override для тестов: часы (default: Date.now) */
  now?: () => number
  /** Override для тестов: конфиг ротации */
  config?: Partial<IpManagerConfig>
}

export type IpManagerConfig = {
  torControlHost: string
  torControlPort: number
  torPassword: string
  proxyUrl: string
  ipCheckServices: string[]
  identityChangeWaitMs: number
  maxRetries: number
  cooldownMs: number
  maxRotationsPerHour: number
}

export const DEFAULT_IP_MANAGER_CONFIG: IpManagerConfig = {
  torControlHost: "127.0.0.1",
  torControlPort: Number(process.env.TOR_CONTROL_PORT ?? 9051),
  torPassword: process.env.TOR_PASSWORD ?? "opencode123",
  proxyUrl: process.env.IP_ROTATION_PROXY_URL ?? "http://127.0.0.1:8888",
  ipCheckServices: [
    "https://api.ipify.org?format=json",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
  ],
  identityChangeWaitMs: 10_000,
  maxRetries: 3,
  cooldownMs: Number(process.env.IP_ROTATION_COOLDOWN_MS ?? 5 * 60 * 1000),
  maxRotationsPerHour: Number(process.env.IP_ROTATION_MAX_PER_HOUR ?? 3),
}

export type IpManager = {
  getState: () => IpState
  refresh: () => Promise<IpState>
  change: () => Promise<IpChangeResult>
  notifyRateLimit: () => void
  subscribe: (listener: (state: IpState) => void) => () => void
  dispose: () => void
}

/** Отправить команды в Tor control на одном TCP-соединении (pipelining). Возвращает строки ответа (250/515). */
export function sendTorCommands(config: IpManagerConfig, ...commands: string[]): Promise<string[]> {
  return new Promise<string[]>((resolve, reject) => {
    const socket = new nodeNet.Socket()
    const statusLines: string[] = []
    let buffer = ""
    let statusCount = 0

    const timeout = setTimeout(() => {
      socket.destroy()
      reject(new Error("Tor control timeout"))
    }, 5000)

    socket.on("error", (err) => {
      clearTimeout(timeout)
      reject(err)
    })

    socket.connect(config.torControlPort, config.torControlHost, () => {
      socket.write(commands.join("\r\n") + "\r\n")
    })

    socket.on("data", (data: Buffer) => {
      buffer += data.toString("utf-8")
      while (buffer.includes("\r\n")) {
        const newlineIdx = buffer.indexOf("\r\n")
        const line = buffer.slice(0, newlineIdx)
        buffer = buffer.slice(newlineIdx + 2)
        if (!line.trim()) continue
        statusLines.push(line)
        if (/^\d{3} /.test(line)) {
          statusCount++
          if (statusCount >= commands.length) {
            clearTimeout(timeout)
            socket.end()
            break
          }
        }
      }
    })

    socket.on("end", () => {
      clearTimeout(timeout)
      resolve(statusLines)
    })
  })
}

/** Проверить, доступен ли Tor control (AUTHENTICATE без NEWNYM — безопасно, не меняет цепь). */
export async function isTorControlAvailable(config: IpManagerConfig): Promise<boolean> {
  try {
    const lines = await sendTorCommands(config, `AUTHENTICATE "${config.torPassword}"`)
    return lines[0]?.startsWith("250") ?? false
  } catch {
    return false
  }
}

/** Получить текущий внешний IP через прокси (несколько сервисов, resilience как в боте). */
export async function getCurrentIP(
  config: IpManagerConfig,
  fetchText: (url: string) => Promise<string>,
): Promise<string | null> {
  for (const url of config.ipCheckServices) {
    try {
      const text = (await fetchText(url)).trim()
      if (!text) continue
      // JSON: { ip | query | origin }
      if (text.startsWith("{")) {
        try {
          const parsed = JSON.parse(text) as Record<string, unknown>
          const value = parsed.ip ?? parsed.query ?? parsed.origin
          if (typeof value === "string" && isIpLike(value)) return value
          continue
        } catch {
          continue
        }
      }
      if (isIpLike(text)) return text
    } catch {
      // следующий сервис
    }
  }
  return null
}

function isIpLike(value: string): boolean {
  return /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value)
}

/**
 * Получить текст по URL ЧЕРЕЗ HTTP-прокси (Tor) явным CONNECT-туннелем.
 *
 * ПОЧЕМУ НЕ electron.net.fetch: Chromium network stack игнорирует env
 * HTTP_PROXY/HTTPS_PROXY и ходит через системный прокси Windows → возвращает
 * реальный публичный IP машины, а не IP Tor-выхода. Поэтому NEWNYM «не работал»:
 * проверка всегда видела один и тот же IP машины.
 *
 * Здесь — обычный Node-стек: для https:// CONNECT-туннель через прокси + TLS,
 * для http:// absolute-form GET. Каждый запрос — свежее соединение с `Connection: close`,
 * поэтому после NEWNYM новый запрос получает новую цепь и новый IP.
 * Работает и в юнит-тестах (bun), где electron недоступен.
 */
function fetchTextViaProxy(proxyUrl: string, url: string, timeoutMs = 8000): Promise<string> {
  const proxy = new URL(proxyUrl)
  const target = new URL(url)
  const isHttps = target.protocol === "https:"

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`fetch timeout after ${timeoutMs}ms`)), timeoutMs)
    const settle = (fn: () => void) => {
      clearTimeout(timer)
      fn()
    }

    const proxyPort = proxy.port ? Number(proxy.port) : 80
    const targetPort = target.port || (isHttps ? 443 : 80)

    if (!isHttps) {
      // Plain HTTP через прокси: absolute-form request line (RFC 7230 §5.3.2)
      const req = nodeHttp.request(
        {
          host: proxy.hostname,
          port: proxyPort,
          method: "GET",
          path: url,
          headers: { Host: target.host, Connection: "close" },
        },
        (res) => {
          let body = ""
          res.setEncoding("utf8")
          res.on("data", (chunk) => (body += chunk))
          res.on("end", () => {
            if (!res.statusCode || res.statusCode >= 400) settle(() => reject(new Error(`HTTP ${res.statusCode}`)))
            else settle(() => resolve(body))
          })
        },
      )
      req.on("error", (err) => settle(() => reject(err)))
      req.end()
      return
    }

    // HTTPS: CONNECT-туннель через прокси, затем TLS внутри туннеля
    const connectReq = nodeHttp.request({
      host: proxy.hostname,
      port: proxyPort,
      method: "CONNECT",
      path: `${target.hostname}:${targetPort}`,
      headers: { Host: `${target.hostname}:${targetPort}` },
    })

    connectReq.on("connect", (res, socket) => {
      if (!res.statusCode || res.statusCode !== 200) {
        socket.destroy()
        settle(() => reject(new Error(`CONNECT ${res.statusCode}`)))
        return
      }
      const tlsSocket = nodeTls.connect({ socket, servername: target.hostname })
      tlsSocket.on("error", (err) => settle(() => reject(err)))

      const req = nodeHttps.request(
        {
          createConnection: () => tlsSocket,
          hostname: target.hostname,
          path: target.pathname + target.search,
          method: "GET",
          headers: { Host: target.host, Connection: "close" },
        },
        (res2) => {
          let body = ""
          res2.setEncoding("utf8")
          res2.on("data", (chunk) => (body += chunk))
          res2.on("end", () => {
            if (!res2.statusCode || res2.statusCode >= 400) settle(() => reject(new Error(`HTTP ${res2.statusCode}`)))
            else settle(() => resolve(body))
          })
        },
      )
      req.on("error", (err) => settle(() => reject(err)))
      req.end()
    })

    connectReq.on("error", (err) => settle(() => reject(err)))
    connectReq.end()
  })
}

function defaultFetchText(url: string, config: IpManagerConfig): Promise<string> {
  return fetchTextViaProxy(config.proxyUrl, url)
}

/**
 * Закрыть keep-alive соединения Chromium network stack.
 * КРИТИЧНО после NEWNYM: иначе следующий fetch переиспользует соединение,
 * открытое через старую цепь Tor, и внешний IP не изменится (лимит не сбросится).
 * Ленивый import: в юнит-тестах (bun) electron недоступен — хук инжектится через deps.
 */
function defaultCloseConnections(): Promise<void> {
  return import("electron").then(({ session }) => session.defaultSession.closeAllConnections())
}

export function createIpManager(deps: IpManagerDeps): IpManager {
  const config: IpManagerConfig = { ...DEFAULT_IP_MANAGER_CONFIG, ...deps.config }
  const logger = deps.logger
  const now = deps.now ?? Date.now
  const fetchText = deps.fetchText ?? ((url: string) => defaultFetchText(url, config))
  const closeConnections = deps.closeConnections ?? defaultCloseConnections

  const listeners = new Set<(state: IpState) => void>()
  const rotationTimestamps: number[] = []

  let state: IpState = {
    available: false,
    unavailableReason: undefined,
    proxyEnvDetected: false,
    status: "idle",
  }
  let running = false

  const emit = () => {
    const snapshot: IpState = { ...state }
    for (const listener of listeners) listener(snapshot)
  }

  const setState = (patch: Partial<IpState>) => {
    state = { ...state, ...patch }
    emit()
  }

  const proxyEnvDetected = () => {
    const httpProxy = process.env.HTTP_PROXY ?? process.env.HTTPS_PROXY ?? ""
    return httpProxy.length > 0
  }

  const withinCooldown = (): number | undefined => {
    if (!state.cooldownUntil) return undefined
    const remaining = state.cooldownUntil - now()
    return remaining > 0 ? remaining : undefined
  }

  const rotationsThisHour = () => {
    const hourAgo = now() - 60 * 60 * 1000
    return rotationTimestamps.filter((t) => t > hourAgo).length
  }

  async function refresh(): Promise<IpState> {
    setState({ status: "checking" })
    const proxy = proxyEnvDetected()
    if (!proxy) {
      setState({
        available: false,
        unavailableReason: "proxy-env-missing",
        proxyEnvDetected: false,
        status: "idle",
      })
      logger.warn("ip rotation: proxy env not detected (HTTP_PROXY/HTTPS_PROXY) — feature disabled")
      return state
    }

    const tor = await isTorControlAvailable(config)
    if (!tor) {
      setState({
        available: false,
        unavailableReason: "tor-unreachable",
        proxyEnvDetected: true,
        status: "idle",
      })
      logger.warn("ip rotation: Tor control unreachable — feature disabled")
      return state
    }

    const ip = await getCurrentIP(config, fetchText)
    setState({
      available: true,
      unavailableReason: undefined,
      proxyEnvDetected: true,
      currentIp: ip ?? state.currentIp,
      status: "idle",
    })
    return state
  }

  async function change(): Promise<IpChangeResult> {
    if (running) return { ok: false, error: "rotation already in progress" }
    if (!state.available) {
      await refresh()
      if (!state.available) return { ok: false, error: `ip rotation unavailable (${state.unavailableReason})` }
    }

    running = true
    const previousIp = state.currentIp
    setState({ status: "rotating", error: undefined })
    logger.info("ip rotation: starting", { previousIp })

    try {
      // 1. NEWNYM (до 3 попыток, пока IP реально не сменится)
      let newIp: string | null | undefined = previousIp
      const maxAttempts = previousIp ? config.maxRetries : 1
      let attempts = 0
      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        attempts = attempt
        const lines = await sendTorCommands(config, `AUTHENTICATE "${config.torPassword}"`, "SIGNAL NEWNYM")
        if (!lines[0]?.startsWith("250")) {
          throw new Error(`Tor auth failed: ${lines[0] ?? "no response"}`)
        }
        if (!lines[1]?.startsWith("250")) {
          throw new Error(`Tor NEWNYM failed: ${lines[1] ?? "no response"}`)
        }
        await new Promise((resolve) => setTimeout(resolve, config.identityChangeWaitMs))
        // Закрыть keep-alive соединения: иначе fetch пойдёт по старой цепи Tor и вернёт прежний IP.
        await closeConnections()
        newIp = await getCurrentIP(config, fetchText)
        if (previousIp && newIp && newIp !== previousIp) break
      }

      const changed = Boolean(previousIp && newIp && newIp !== previousIp)
      rotationTimestamps.push(now())
      if (rotationTimestamps.length > 10) rotationTimestamps.shift()

      setState({
        currentIp: newIp ?? previousIp,
        status: "idle",
        lastChangedAt: now(),
        cooldownUntil: now() + config.cooldownMs,
      })
      logger.info("ip rotation: done", { previousIp, newIp, attempts, changed })

      // 2. Мягкий рестарт сервера на том же порту/пароле: окно не закрывается,
      //    renderer переживает обрыв через SSE reconnect (SDK exponential backoff),
      //    история сессии подтягивается из БД сервера — пользователь продолжает
      //    работу с того же места, как в боте /id.
      const restarted = await deps.restartServer()
      if (!restarted) {
        logger.warn("ip rotation: soft server restart unavailable/failed — falling back to full app relaunch")
        deps.relaunch()
      }

      return { ok: true, previousIp, currentIp: newIp ?? "" }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      setState({ status: "error", error: message })
      logger.error("ip rotation: failed", error)
      return { ok: false, error: message }
    } finally {
      running = false
    }
  }

  function notifyRateLimit(): void {
    if (!state.available) {
      void refresh().then(() => {
        if (state.available) scheduleRotation()
      })
      return
    }
    scheduleRotation()
  }

  function scheduleRotation(): void {
    const cooldown = withinCooldown()
    if (cooldown) {
      logger.warn("ip rotation: rate limit hit but cooldown active", { remainingMs: cooldown })
      return
    }
    const perHour = rotationsThisHour()
    if (perHour >= config.maxRotationsPerHour) {
      logger.warn("ip rotation: rate limit hit but max/hour reached", { perHour })
      return
    }
    logger.info("ip rotation: auto-rotating on rate limit")
    void change()
  }

  const manager: IpManager = {
    getState: () => ({ ...state }),
    refresh,
    change,
    notifyRateLimit,
    subscribe: (listener) => {
      listeners.add(listener)
      listener({ ...state })
      return () => listeners.delete(listener)
    },
    dispose: () => {
      listeners.clear()
      running = false
    },
  }

  // Стартовый прогон — определяем доступность (best effort, не блокируем запуск)
  void refresh().catch((error) => logger.warn("ip rotation: initial refresh failed", error))

  return manager
}
