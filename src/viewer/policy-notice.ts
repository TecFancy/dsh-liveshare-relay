/**
 * Баннер «политика доступа к сеансу» на зрительской странице.
 *
 * Релей не рисует свой UI: он отдаёт страницу владельца (DSH) и лишь вклеивает
 * скрипты в `<head>`. DSH о политике не знает и предупреждение не рисует, поэтому
 * единственное место для него — этот скрипт: он читает состояние из
 * `GET /__liveshare/context` (`capabilities.watchOnly` / `capabilities.policy`) и
 * показывает плашку до первой попытки отправки.
 *
 * Скрипт самодостаточный (никаких импортов и сборки в браузере) и весь обёрнут в
 * `try { … } catch {}` — сломанный баннер не должен ронять зрительскую страницу.
 *
 * Цвета плашки — токены DSH из той же пары, что у баннера `#liveshare-viewer-status`:
 * `--dsw-alias-bg-layer-2` / `--dsw-alias-label-primary` / `--dsw-alias-border-l2`
 * с системными fallback `Canvas` / `CanvasText`. Тёмная палитра DSH включается
 * атрибутом `body[data-ds-dark-theme]` (`dsh-client-ui-theme/src/styles/design-platform.css`),
 * поэтому цвета меняются без перезагрузки и без детекта темы в скрипте. Раньше фон
 * задавался токеном `--dsw-alias-bg-elevated`, которого в палитре нет: `var()` падал
 * в `#fff`, а `--dsw-alias-label-primary` в тёмной теме светлый — выходило белое на
 * белом.
 */

import type { SharePolicy } from '../store/index.js';
import {
  policyBannerTexts,
  VIEWER_POLICY_NOTICE_ID,
  type PolicyBannerTexts,
  type ViewerLocale,
} from './messages.js';

/** Состояние политики для страницы: что за политика и действует ли она на зрителя. */
export interface ViewerPolicyState {
  readonly policy: SharePolicy;
  /**
   * Эффективный «только просмотр» для этого зрителя (политика шара `watch-only`
   * или отсутствие `canInteract`). Именно это значение решает, показывать ли баннер.
   */
  readonly watchOnly: boolean;
}

/** Параметры скрипта баннера. */
export interface ViewerPolicyNoticeOptions extends ViewerPolicyState {
  /** Префикс, под которым relay отдаёт страницу (сейчас пустой). */
  readonly basePath: string;
  /** id share: по нему скрипт перечитывает контекст. */
  readonly shareId: string;
}

/** Тексты всех трёх локалей: язык баннера скрипт выбирает сам по `<html lang>`. */
const BANNER_TEXTS: Readonly<Record<ViewerLocale, PolicyBannerTexts>> = {
  ru: policyBannerTexts('ru'),
  en: policyBannerTexts('en'),
  zh: policyBannerTexts('zh'),
};

/**
 * Собрать скрипт баннера.
 *
 * Конфиг (включая тексты) зашивается как JSON: `<` экранируется в `\u003c`, чтобы
 * `</script>` в данных не закрыл тег, а `\u2028`/`\u2029` — потому что до ES2019 они
 * были недопустимы в строковых литералах.
 * @param options - состояние политики и параметры страницы.
 * @returns Готовый к вставке в `<script>` код (без самого тега).
 */
export function viewerPolicyNoticeScript(
  options: ViewerPolicyNoticeOptions,
): string {
  const config = JSON.stringify({
    id: VIEWER_POLICY_NOTICE_ID,
    basePath: options.basePath,
    shareId: options.shareId,
    policy: options.policy,
    watchOnly: options.watchOnly,
    texts: BANNER_TEXTS,
  })
    .replace(/</gu, '\\u003c')
    .replace(/\u2028/gu, '\\u2028')
    .replace(/\u2029/gu, '\\u2029');

  return `(function () {
  try {
    var cfg = ${config};
    var state = { policy: cfg.policy, watchOnly: cfg.watchOnly === true };
    var refreshing = false;
    var lastRefresh = 0;
    // Событие, заблокированное троттлингом, не теряем: взводим один хвостовой
    // refresh на остаток окна (trailing) либо добираем его по завершении
    // текущего запроса (pending), иначе баннер ждал бы нового focus.
    var trailing = null;
    var pending = false;
    var REFRESH_MIN_MS = 3000;
    var REFRESH_TIMEOUT_MS = 10000;
    var observedBanner = null;

    function docLang() {
      var root = document.documentElement;
      return root && typeof root.lang === 'string' ? root.lang.toLowerCase() : '';
    }
    function locale() {
      var lang = docLang();
      if (lang.indexOf('ru') === 0) return 'ru';
      if (lang.indexOf('zh') === 0) return 'zh';
      return 'en';
    }
    function bannerText() {
      var texts = cfg.texts[locale()] || cfg.texts.en;
      return state.policy === 'watch-only' ? texts.policy : texts.account;
    }
    // DSH-баннер состояния висит там же сверху: если он виден, сдвигаем плашку ниже,
    // чтобы не наложиться. Разметка чужая — при её смене остаётся fallback top: 12px.
    function dshBannerBottom() {
      var el = document.getElementById('liveshare-viewer-status');
      if (!el) return null;
      var display = '';
      try {
        display = window.getComputedStyle(el).display;
      } catch (e) {
        display = el.style && el.style.display ? el.style.display : '';
      }
      if (display === 'none') return null;
      var rect = el.getBoundingClientRect();
      if (!rect || rect.height <= 0) return null;
      return rect.bottom;
    }
    function observeDshBanner() {
      var el = document.getElementById('liveshare-viewer-status');
      if (!el || el === observedBanner) return;
      observedBanner = el;
      if (typeof MutationObserver === 'undefined') return;
      try {
        new MutationObserver(function () {
          render();
        }).observe(el, { attributes: true, attributeFilter: ['style', 'class'] });
      } catch (e) {}
    }
    function removeNotice() {
      var el = document.getElementById(cfg.id);
      if (el && el.parentNode) el.parentNode.removeChild(el);
    }
    function render() {
      observeDshBanner();
      if (!state.watchOnly) {
        removeNotice();
        return;
      }
      if (!document.body) return;
      var el = document.getElementById(cfg.id);
      if (!el) {
        el = document.createElement('div');
        el.id = cfg.id;
        el.setAttribute('role', 'status');
        el.setAttribute('aria-live', 'polite');
        el.style.position = 'fixed';
        el.style.left = '50%';
        el.style.transform = 'translateX(-50%)';
        el.style.zIndex = '2147483000';
        el.style.maxWidth = 'min(640px, calc(100vw - 32px))';
        el.style.boxSizing = 'border-box';
        el.style.padding = '10px 16px';
        el.style.borderRadius = '10px';
        el.style.font = '13px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif';
        el.style.textAlign = 'center';
        el.style.pointerEvents = 'none';
        // Цвета — та же пара токенов, что у баннера DSH #liveshare-viewer-status:
        // светлые значения в body{}, тёмные — в body[data-ds-dark-theme]{}
        // (dsh-client-ui-theme design-platform.css). Fallback — системные
        // Canvas/CanvasText: они следуют за :root{color-scheme}, который DSH ставит
        // по активной теме, поэтому баннер читаем и без таблицы токенов.
        el.style.background = 'var(--dsw-alias-bg-layer-2, Canvas)';
        el.style.color = 'var(--dsw-alias-label-primary, CanvasText)';
        el.style.border = '1px solid var(--dsw-alias-border-l2, CanvasText)';
        el.style.boxShadow = '0 4px 16px rgba(0, 0, 0, 0.12)';
        document.body.appendChild(el);
      }
      el.setAttribute(
        'data-liveshare-policy-notice',
        state.policy === 'watch-only' ? 'policy' : 'account',
      );
      var text = bannerText();
      if (el.textContent !== text) el.textContent = text;
      var bottom = dshBannerBottom();
      el.style.top = bottom === null ? '12px' : String(bottom + 8) + 'px';
    }
    function apply(body) {
      if (!body || typeof body !== 'object') return;
      var caps = body.capabilities;
      if (!caps || typeof caps !== 'object') return;
      if (typeof caps.watchOnly === 'boolean') state.watchOnly = caps.watchOnly;
      if (caps.policy === 'watch-only' || caps.policy === 'interactive') {
        state.policy = caps.policy;
      }
      render();
    }
    // Хвостовой refresh: один таймер на остаток окна троттлинга. Повторные
    // события лишь не дают завести второй таймер.
    function scheduleTrailing() {
      pending = false;
      if (trailing !== null) return;
      var wait = REFRESH_MIN_MS - (Date.now() - lastRefresh);
      if (wait < 0) wait = 0;
      trailing = setTimeout(function () {
        trailing = null;
        refresh(false);
      }, wait);
    }
    function refresh(force) {
      var now = Date.now();
      if (refreshing) {
        // Запрос уже в полёте: добьём событие сразу после его завершения.
        if (!force) pending = true;
        return;
      }
      if (!force && now - lastRefresh < REFRESH_MIN_MS) {
        scheduleTrailing();
        return;
      }
      refreshing = true;
      lastRefresh = now;
      var url =
        cfg.basePath +
        '/__liveshare/context?shareId=' +
        encodeURIComponent(cfg.shareId);
      var options = {
        credentials: 'same-origin',
        headers: { accept: 'application/json' },
      };
      if (
        typeof AbortSignal !== 'undefined' &&
        typeof AbortSignal.timeout === 'function'
      ) {
        options.signal = AbortSignal.timeout(REFRESH_TIMEOUT_MS);
      }
      var request;
      try {
        request = fetch(url, options);
      } catch (e) {
        refreshing = false;
        return;
      }
      request
        .then(function (response) {
          if (!response || response.status !== 200) return undefined;
          return response.json();
        })
        .then(function (body) {
          apply(body);
        })
        .catch(function () {})
        .then(function () {
          refreshing = false;
          // Отложенное событие: окно троттлинга уже истекло, пока шёл запрос.
          if (pending) scheduleTrailing();
        });
    }
    function start() {
      render();
      refresh(true);
      window.addEventListener('focus', function () {
        refresh(false);
      });
      document.addEventListener('visibilitychange', function () {
        if (!document.hidden) refresh(false);
      });
      window.addEventListener('resize', function () {
        render();
      });
      if (typeof MutationObserver !== 'undefined') {
        try {
          var observer = new MutationObserver(function () {
            observeDshBanner();
            render();
          });
          if (document.documentElement) {
            observer.observe(document.documentElement, {
              attributes: true,
              attributeFilter: ['lang'],
            });
          }
          if (document.body) {
            observer.observe(document.body, { childList: true });
          }
        } catch (e) {}
      }
    }
    if (document.body) start();
    else document.addEventListener('DOMContentLoaded', start);
  } catch (e) {}
})();`;
}
