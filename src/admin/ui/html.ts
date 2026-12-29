/**
 * Общие хелперы серверного рендера HTML: экранирование и каркас документа.
 *
 * Веб-страницы релея собираются строками и отдаются через `sendHtml`
 * (`no-store`, `nosniff`, `no-referrer`): без внешних ресурсов и без фреймворков.
 * Всё, что пришло из данных (имена, роли, URL), проходит через `escapeHtml` —
 * и в тексте, и в значениях атрибутов.
 */

/**
 * Экранировать текст для вставки в HTML.
 * @param value - произвольная строка (данные пользователя, путь, URL).
 * @returns безопасная для разметки строка.
 */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;")
    .replace(/"/gu, "&quot;")
    .replace(/'/gu, "&#39;");
}

/** Базовые стили страниц: каркас формы, блоки, сообщения. Без внешних ресурсов. */
const BASE_STYLES = [
  "body{font-family:system-ui,sans-serif;max-width:32rem;margin:6vh auto;padding:0 1.25rem;color:#222}",
  "h1{font-size:1.3rem;margin:0 0 .5rem}",
  "h2{font-size:1.05rem;margin:1.5rem 0 .5rem}",
  "h3{font-size:.95rem;margin:1.1rem 0 .4rem}",
  "p.lede{color:#666;font-size:.9rem;margin:0 0 1.2rem}",
  "label{display:block;margin:.7rem 0 .3rem;font-size:.9rem;color:#555}",
  "label.inline{display:flex;gap:.5rem;align-items:flex-start;margin:.5rem 0;color:#222}",
  "input:not([type=checkbox]){width:100%;padding:.55rem;font-size:1rem;border:1px solid #ccc;border-radius:.3rem;box-sizing:border-box}",
  "fieldset{border:1px solid #ddd;border-radius:.3rem;margin:1rem 0 0;padding:.4rem .8rem .8rem}",
  "legend{font-size:.9rem;color:#555;padding:0 .3rem}",
  "button{margin-top:1rem;padding:.55rem 1rem;font-size:.95rem;cursor:pointer;border:0;border-radius:.3rem;background:#222;color:#fff}",
  "button.secondary{background:#fff;color:#222;border:1px solid #ccc}",
  ".error{color:#b00020;font-size:.9rem}",
  ".notice{color:#166534;font-size:.9rem}",
  "section{border-top:1px solid #eee;margin-top:1.5rem;padding-top:.5rem}",
  "pre{background:#f6f6f6;padding:.75rem;border-radius:.3rem;overflow-x:auto;font-size:.8rem}",
  "code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em}",
  ".badge{display:inline-block;padding:.05rem .45rem;border-radius:999px;background:#eee;font-size:.78rem;margin-right:.3rem}",
].join("\n");

/**
 * Собрать полный HTML-документ страницы.
 * @param options - заголовок `<title>` (он же `<h1>` у страниц-заглушек) и тело.
 * @returns документ целиком.
 */
export function renderDocument(options: {
  readonly title: string;
  readonly body: string;
}): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(options.title)}</title>
<style>
${BASE_STYLES}
</style></head>
<body>
${options.body}
</body></html>`;
}

/**
 * Блок сообщения об ошибке формы.
 * @param message - текст ошибки; `undefined` — блока нет.
 * @returns HTML или пустая строка.
 */
export function renderError(message: string | undefined): string {
  return message === undefined
    ? ""
    : `<p class="error" role="alert">${escapeHtml(message)}</p>`;
}

/**
 * Блок уведомления (успех, баннер).
 * @param message - текст; `undefined` — блока нет.
 * @returns HTML или пустая строка.
 */
export function renderNotice(message: string | undefined): string {
  return message === undefined
    ? ""
    : `<p class="notice" role="status">${escapeHtml(message)}</p>`;
}

/**
 * Чекбокс с подписью: `<label class="inline">`.
 * @param name - имя поля формы.
 * @param value - значение поля.
 * @param label - подпись.
 * @param checked - отмечен ли.
 * @returns HTML.
 */
export function renderCheckbox(
  name: string,
  value: string,
  label: string,
  checked: boolean,
): string {
  return `<label class="inline"><input type="checkbox" name="${escapeHtml(name)}" value="${escapeHtml(value)}"${checked ? " checked" : ""}> <span>${escapeHtml(label)}</span></label>`;
}
