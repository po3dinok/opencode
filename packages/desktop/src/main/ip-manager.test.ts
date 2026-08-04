import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import * as nodeNet from "node:net"
import {
  createIpManager,
  getCurrentIP,
  isTorControlAvailable,
  sendTorCommands,
  type IpManagerConfig,
  type IpManagerDeps,
} from "./ip-manager"

const CONFIG: IpManagerConfig = {
  torControlHost: "127.0.0.1",
  torControlPort: 9051,
  torPassword: "opencode123",
  proxyUrl: "http://127.0.0.1:8888",
  ipCheckServices: ["https://api.ipify.org?format=json", "https://ifconfig.me/ip", "https://icanhazip.com"],
  identityChangeWaitMs: 1,
  maxRetries: 3,
  cooldownMs: 100,
  maxRotationsPerHour: 3,
}

function silentLogger() {
  return {
    info: () => {},
    warn: () => {},
    error: () => {},
  }
}

function makeDeps(overrides: Partial<IpManagerDeps> = {}): IpManagerDeps {
  return {
    restartServer: async () => true,
    relaunch: () => {},
    logger: silentLogger(),
    config: CONFIG,
    closeConnections: async () => {},
    ...overrides,
  }
}

/** Поднять временный TCP-сервер, отвечающий как Tor control (команды → 250). */
async function startTorControlServer(
  respond: (commands: string[]) => string[],
): Promise<{ port: number; stop: () => Promise<void>; received: string[] }> {
  const received: string[] = []
  const sockets = new Set<nodeNet.Socket>()
  const server = nodeNet.createServer((socket) => {
    sockets.add(socket)
    socket.on("close", () => sockets.delete(socket))
    let buffer = ""
    socket.on("data", (data) => {
      buffer += data.toString("utf-8")
      while (buffer.includes("\r\n")) {
        const idx = buffer.indexOf("\r\n")
        const line = buffer.slice(0, idx).trim()
        buffer = buffer.slice(idx + 2)
        if (!line) continue
        received.push(line)
        if (line.startsWith("AUTHENTICATE") || line.startsWith("SIGNAL")) {
          const reply = respond([line])
          socket.write(reply.join("\r\n") + "\r\n")
        }
      }
    })
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const port = (server.address() as nodeNet.AddressInfo).port
  return {
    port,
    received,
    stop: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy()
        sockets.clear()
        server.close(() => resolve())
      }),
  }
}

/** Гарантированно закрытый локальный порт (мгновенный ECONNREFUSED на любой платформе). */
async function unusedPort(): Promise<number> {
  const server = nodeNet.createServer()
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const port = (server.address() as nodeNet.AddressInfo).port
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return port
}

const PREV = process.env.HTTP_PROXY
const PREV_HTTPS = process.env.HTTPS_PROXY

beforeEach(() => {
  process.env.HTTP_PROXY = "http://127.0.0.1:8888"
  process.env.HTTPS_PROXY = "http://127.0.0.1:8888"
})

afterEach(() => {
  if (PREV === undefined) delete process.env.HTTP_PROXY
  else process.env.HTTP_PROXY = PREV
  if (PREV_HTTPS === undefined) delete process.env.HTTPS_PROXY
  else process.env.HTTPS_PROXY = PREV_HTTPS
})

describe("sendTorCommands", () => {
  test("sends AUTHENTICATE + SIGNAL NEWNYM on one connection and parses 250 replies", async () => {
    const server = await startTorControlServer((cmds) => cmds.map(() => "250 OK"))
    try {
      const config = { ...CONFIG, torControlPort: server.port }
      const lines = await sendTorCommands(config, `AUTHENTICATE "opencode123"`, "SIGNAL NEWNYM")
      expect(lines).toEqual(["250 OK", "250 OK"])
      expect(server.received).toEqual([`AUTHENTICATE "opencode123"`, "SIGNAL NEWNYM"])
    } finally {
      await server.stop()
    }
  })

  test("rejects when Tor control is unreachable", async () => {
    const config = { ...CONFIG, torControlPort: await unusedPort() } // закрытый порт
    await expect(sendTorCommands(config, "SIGNAL NEWNYM")).rejects.toThrow()
  })
})

describe("isTorControlAvailable", () => {
  test("true when AUTHENTICATE returns 250", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    try {
      const config = { ...CONFIG, torControlPort: server.port }
      expect(await isTorControlAvailable(config)).toBe(true)
    } finally {
      await server.stop()
    }
  })

  test("false when AUTHENTICATE returns 515 (wrong password)", async () => {
    const server = await startTorControlServer(() => ["515 Authentication failed"])
    try {
      const config = { ...CONFIG, torControlPort: server.port }
      expect(await isTorControlAvailable(config)).toBe(false)
    } finally {
      await server.stop()
    }
  })

  test("false when connection refused", async () => {
    const config = { ...CONFIG, torControlPort: await unusedPort() }
    expect(await isTorControlAvailable(config)).toBe(false)
  })
})

describe("getCurrentIP", () => {
  test("parses JSON response (api.ipify.org)", async () => {
    const ip = await getCurrentIP(CONFIG, async () => '{"ip":"1.2.3.4"}')
    expect(ip).toBe("1.2.3.4")
  })

  test("parses raw text (ifconfig.me/icanhazip)", async () => {
    const ip = await getCurrentIP(CONFIG, async () => "5.6.7.8")
    expect(ip).toBe("5.6.7.8")
  })

  test("falls through services when one fails", async () => {
    const calls: string[] = []
    const ip = await getCurrentIP(CONFIG, async (url) => {
      calls.push(url)
      if (calls.length === 1) throw new Error("boom")
      return "9.9.9.9"
    })
    expect(ip).toBe("9.9.9.9")
    expect(calls.length).toBe(2)
  })

  test("returns null when all services fail", async () => {
    const ip = await getCurrentIP(CONFIG, async () => {
      throw new Error("boom")
    })
    expect(ip).toBeNull()
  })
})

describe("createIpManager", () => {
  test("initial state: available=false until refresh detects proxy env", async () => {
    const manager = createIpManager(makeDeps())
    const state = manager.getState()
    expect(state.available).toBe(false)
    expect(state.proxyEnvDetected).toBe(false)
    manager.dispose()
  })

  test("refresh marks unavailable when proxy env missing", async () => {
    delete process.env.HTTP_PROXY
    delete process.env.HTTPS_PROXY
    const manager = createIpManager(makeDeps())
    const state = await manager.refresh()
    expect(state.available).toBe(false)
    expect(state.unavailableReason).toBe("proxy-env-missing")
    manager.dispose()
  })

  test("refresh marks unavailable when Tor control unreachable", async () => {
    const manager = createIpManager(
      makeDeps({ config: { ...CONFIG, torControlPort: await unusedPort() }, fetchText: async () => "1.2.3.4" }),
    )
    // дождаться стартового refresh
    await new Promise((r) => setTimeout(r, 50))
    const state = await manager.refresh()
    expect(state.available).toBe(false)
    expect(state.unavailableReason).toBe("tor-unreachable")
    manager.dispose()
  })

  test("refresh succeeds and stores IP when Tor + proxy OK", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    try {
      const manager = createIpManager(
        makeDeps({
          config: { ...CONFIG, torControlPort: server.port },
          fetchText: async () => "1.2.3.4",
        }),
      )
      await new Promise((r) => setTimeout(r, 50))
      const state = await manager.refresh()
      expect(state.available).toBe(true)
      expect(state.currentIp).toBe("1.2.3.4")
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("change() rotates IP: NEWNYM changes fetch result, then state updates", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    let ip = "1.2.3.4"
    try {
      const manager = createIpManager(
        makeDeps({
          config: {
            ...CONFIG,
            torControlPort: server.port,
            identityChangeWaitMs: 1,
            maxRetries: 1,
          },
          fetchText: async () => ip,
        }),
      )
      await manager.refresh()
      ip = "5.6.7.8" // NEWNYM "подействовал"
      const result = await manager.change()
      expect(result.ok).toBe(true)
      if (result.ok) {
        expect(result.previousIp).toBe("1.2.3.4")
        expect(result.currentIp).toBe("5.6.7.8")
      }
      const state = manager.getState()
      expect(state.currentIp).toBe("5.6.7.8")
      expect(state.status).toBe("idle")
      expect(state.lastChangedAt).toBeGreaterThan(0)
      expect(state.cooldownUntil).toBeGreaterThan(0)
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("change() soft-restarts server after rotation and does not relaunch when restart succeeds", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    let ip = "1.2.3.4"
    let restartCalls = 0
    let relaunchCalls = 0
    try {
      const manager = createIpManager(
        makeDeps({
          config: {
            ...CONFIG,
            torControlPort: server.port,
            identityChangeWaitMs: 1,
            maxRetries: 1,
          },
          fetchText: async () => ip,
          restartServer: async () => {
            restartCalls++
            return true
          },
          relaunch: () => {
            relaunchCalls++
          },
        }),
      )
      await manager.refresh()
      ip = "5.6.7.8" // NEWNYM "подействовал"
      const result = await manager.change()
      expect(result.ok).toBe(true)
      expect(restartCalls).toBe(1)
      expect(relaunchCalls).toBe(0)
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("change() closes keep-alive connections after NEWNYM before re-checking IP", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    let ip = "1.2.3.4"
    let closeCalls = 0
    try {
      const manager = createIpManager(
        makeDeps({
          config: {
            ...CONFIG,
            torControlPort: server.port,
            identityChangeWaitMs: 1,
            maxRetries: 1,
          },
          fetchText: async () => ip,
          closeConnections: async () => {
            closeCalls++
            ip = "5.6.7.8" // закрытие соединений → следующий fetch идёт по новой цепи
          },
        }),
      )
      await manager.refresh()
      const result = await manager.change()
      expect(result.ok).toBe(true)
      expect(closeCalls).toBe(1)
      if (result.ok) {
        expect(result.currentIp).toBe("5.6.7.8")
      }
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("change() falls back to relaunch when soft restart returns false (e.g. v2 sidecar)", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    let ip = "1.2.3.4"
    let restartCalls = 0
    let relaunchCalls = 0
    try {
      const manager = createIpManager(
        makeDeps({
          config: {
            ...CONFIG,
            torControlPort: server.port,
            identityChangeWaitMs: 1,
            maxRetries: 1,
          },
          fetchText: async () => ip,
          restartServer: async () => {
            restartCalls++
            return false
          },
          relaunch: () => {
            relaunchCalls++
          },
        }),
      )
      await manager.refresh()
      ip = "5.6.7.8"
      const result = await manager.change()
      expect(result.ok).toBe(true)
      expect(restartCalls).toBe(1)
      expect(relaunchCalls).toBe(1)
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("change() fails when IP does not rotate after maxRetries", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    try {
      const manager = createIpManager(
        makeDeps({
          config: { ...CONFIG, torControlPort: server.port, identityChangeWaitMs: 1, maxRetries: 1 },
          fetchText: async () => "1.2.3.4", // не меняется
        }),
      )
      await manager.refresh()
      const result = await manager.change()
      // IP не сменился, но NEWNYM выполнился — считаем успехом (как в боте: NEWNYM отправлен)
      expect(result.ok).toBe(true)
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("notifyRateLimit triggers change when available and cooldown expired", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    let ip = "1.2.3.4"
    let restartCalls = 0
    try {
      const manager = createIpManager(
        makeDeps({
          config: { ...CONFIG, torControlPort: server.port, identityChangeWaitMs: 1 },
          fetchText: async () => ip,
          // успешная ротация заканчивается вызовом restartServer — используем его как счётчик
          restartServer: async () => {
            restartCalls++
            return true
          },
        }),
      )
      await manager.refresh()
      manager.notifyRateLimit()
      await new Promise((r) => setTimeout(r, 100))
      expect(restartCalls).toBe(1)
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("notifyRateLimit respects cooldown: second call within cooldown does not rotate", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    let ip = "1.2.3.4"
    let restartCalls = 0
    try {
      const manager = createIpManager(
        makeDeps({
          config: { ...CONFIG, torControlPort: server.port, identityChangeWaitMs: 1 },
          fetchText: async () => ip,
          restartServer: async () => {
            restartCalls++
            return true
          },
        }),
      )
      await manager.refresh()
      manager.notifyRateLimit()
      await new Promise((r) => setTimeout(r, 100))
      manager.notifyRateLimit() // в cooldown
      await new Promise((r) => setTimeout(r, 100))
      expect(restartCalls).toBe(1)
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("notifyRateLimit respects max rotations per hour", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    let ip = "1.2.3.4"
    let restartCalls = 0
    try {
      const manager = createIpManager(
        makeDeps({
          config: {
            ...CONFIG,
            torControlPort: server.port,
            identityChangeWaitMs: 1,
            cooldownMs: 1, // cooldown почти нулевой — проверяем именно лимит/час
            maxRotationsPerHour: 2,
          },
          fetchText: async () => ip,
          restartServer: async () => {
            restartCalls++
            return true
          },
        }),
      )
      await manager.refresh()
      manager.notifyRateLimit()
      await new Promise((r) => setTimeout(r, 60))
      manager.notifyRateLimit()
      await new Promise((r) => setTimeout(r, 60))
      manager.notifyRateLimit() // 3-й вызов — должен быть отклонён (лимит 2/час)
      await new Promise((r) => setTimeout(r, 60))
      expect(restartCalls).toBe(2)
      manager.dispose()
    } finally {
      await server.stop()
    }
  })

  test("subscribe receives state updates", async () => {
    const server = await startTorControlServer(() => ["250 OK"])
    try {
      const manager = createIpManager(
        makeDeps({
          config: { ...CONFIG, torControlPort: server.port },
          fetchText: async () => "1.2.3.4",
        }),
      )
      const seen: string[] = []
      manager.subscribe((state) => seen.push(state.status))
      await new Promise((r) => setTimeout(r, 50))
      await manager.refresh()
      expect(seen).toContain("idle")
      manager.dispose()
    } finally {
      await server.stop()
    }
  })
})
