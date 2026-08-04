/**
 * IP rotation (Tor) — типы, общие для main/renderer desktop.
 * Импортируются из packages/desktop через `@opencode-ai/app/ip/types`.
 * web/TUI не используют — фича desktop-only (см. Platform.ip).
 */

export type IpStatus = "idle" | "checking" | "rotating" | "error"

export type IpState = {
  /** Tor control доступен и прокси-окружение задано */
  available: boolean
  /** Причина недоступности (для UI-подсказки) */
  unavailableReason?: "tor-unreachable" | "proxy-env-missing" | "remote-server"
  currentIp?: string
  status: IpStatus
  lastChangedAt?: number
  cooldownUntil?: number
  /** Ошибка последней попытки (текст для тоста) */
  error?: string
  /** Прокси-окружение обнаружено при старте */
  proxyEnvDetected: boolean
}

export type IpChangeResult =
  | { ok: true; previousIp?: string; currentIp: string }
  | { ok: false; error: string }

/**
 * API, который desktop-платформа даёт renderer'у.
 * Опциональный член Platform — на web/TUI равен undefined.
 */
export type IpPlatform = {
  getState(): Promise<IpState>
  /** Перепроверить доступность (Tor/proxy) и обновить состояние */
  refresh(): Promise<IpState>
  change(): Promise<IpChangeResult>
  /** fire-and-forget: renderer уведомляет main о лимите (free tier / 429) */
  notifyRateLimit(): void
  /** подписка на обновления состояния (push из main) */
  subscribe(listener: (state: IpState) => void): () => void
}
