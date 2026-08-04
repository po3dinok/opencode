import { createEffect, createSignal, onCleanup, Show } from "solid-js"
import { ButtonV2 } from "@opencode-ai/ui/v2/button-v2"
import { Icon as IconV2 } from "@opencode-ai/ui/v2/icon"
import { TooltipV2 } from "@opencode-ai/ui/v2/tooltip-v2"
import { useLanguage } from "@/context/language"
import { usePlatform } from "@/context/platform"
import { showToast } from "@/utils/toast"
import type { IpState } from "./types"

/**
 * Виджет смены IP (Tor NEWNYM) в нижней панели PromptInputV2.
 *
 * Показывает текущий внешний IP и по клику инициирует ротацию (main process:
 * NEWNYM → мягкий рестарт sidecar на том же порту/пароле — renderer переживает
 * обрыв через SSE reconnect SDK). Скрыт, если фича недоступна (нет прокси/Tor,
 * удалённый сервер, web/TUI — там Platform.ip === undefined).
 */
export function IpWidget() {
  const language = useLanguage()
  const platform = usePlatform()
  const [state, setState] = createSignal<IpState>()
  const [changing, setChanging] = createSignal(false)

  createEffect(() => {
    const api = platform.ip
    if (!api) return
    let disposed = false
    void api.getState().then((next) => {
      if (!disposed) setState(next)
    })
    const unsubscribe = api.subscribe((next) => setState(next))
    onCleanup(() => {
      disposed = true
      unsubscribe()
    })
  })

  const rotate = async () => {
    const api = platform.ip
    if (!api || changing()) return
    setChanging(true)
    try {
      const result = await api.change()
      if (result.ok) {
        showToast({ title: language.t("ip.change.success") })
      } else {
        showToast({
          variant: "error",
          title: language.t("ip.change.error"),
          description: result.error,
        })
      }
    } catch (error) {
      showToast({
        variant: "error",
        title: language.t("ip.change.error"),
        description: error instanceof Error ? error.message : String(error),
      })
    } finally {
      setChanging(false)
    }
  }

  const busy = () => state()?.status === "rotating" || changing()

  return (
    <Show when={state()?.available}>
      <TooltipV2
        placement="top"
        gutter={4}
        value={busy() ? language.t("ip.status.rotating") : language.t("ip.change.tooltip")}
      >
        <ButtonV2
          type="button"
          variant="ghost-muted"
          size="normal"
          class="shrink-0 ![font-weight:440]"
          style={{ height: "28px" }}
          disabled={busy()}
          onClick={rotate}
          aria-label={language.t("ip.change.tooltip")}
        >
          <IconV2 name="branch" class="size-4 shrink-0 opacity-60" />
          <span class="max-w-[110px] truncate tabular-nums leading-4">{state()?.currentIp ?? "…"}</span>
        </ButtonV2>
      </TooltipV2>
    </Show>
  )
}
