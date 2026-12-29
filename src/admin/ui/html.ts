/**
 * Общие хелперы серверного рендера HTML: экранирование, каркас документа и
 * блоки разметки (навигация, таблицы, бейджи, сообщения).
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
  "body.wide{max-width:64rem}",
  "h1{font-size:1.3rem;margin:0 0 .5rem}",
  "h2{font-size:1.05rem;margin:1.5rem 0 .5rem}",
  "h3{font-size:.95rem;margin:1.1rem 0 .4rem}",
  "p.lede{color:#666;font-size:.9rem;margin:0 0 1.2rem}",
  "label{display:block;margin:.7rem 0 .3rem;font-size:.9rem;color:#555}",
  "label.inline{display:flex;gap:.5rem;align-items:flex-start;margin:.5rem 0;color:#222}",
  "input:not([type=checkbox]){width:100%;padding:.55rem;font-size:1rem;border:1px solid #ccc;border-radius:.3rem;box-sizing:border-box}",
  "input[type=text]::placeholder{color:#999}",
  "fieldset{border:1px solid #ddd;border-radius:.3rem;margin:1rem 0 0;padding:.4rem .8rem .8rem}",
  "legend{font-size:.9rem;color:#555;padding:0 .3rem}",
  "button{margin-top:1rem;padding:.55rem 1rem;font-size:.95rem;cursor:pointer;border:0;border-radius:.3rem;background:#222;color:#fff}",
  "button.secondary{background:#fff;color:#222;border:1px solid #ccc}",
  "button.danger{background:#b00020}",
  ".error{color:#b00020;font-size:.9rem}",
  ".notice{color:#166534;font-size:.9rem}",
  "section{border-top:1px solid #eee;margin-top:1.5rem;padding-top:.5rem}",
  "pre{background:#f6f6f6;padding:.75rem;border-radius:.3rem;overflow-x:auto;font-size:.8rem}",
  "code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em}",
  ".badge{display:inline-block;padding:.05rem .45rem;border-radius:999px;background:#eee;font-size:.78rem;margin-right:.3rem}",
  ".badge.ok{background:#dcfce7}",
  ".badge.warn{background:#fef3c7}",
  ".badge.danger{background:#fee2e2}",
  ".badge.muted{background:#eee;color:#666}",
  "nav{display:flex;gap:.9rem;align-items:baseline;flex-wrap:wrap;margin-bottom:1.2rem;font-size:.92rem}",
  "nav a{color:#1d4ed8;text-decoration:none}",
  "nav a.active{font-weight:600;text-decoration:underline}",
  "nav .spacer{flex:1}",
  "a{color:#1d4ed8}",
  ".tabs{margin:.3rem 0 .6rem;font-size:.92rem}",
  ".tabs a{margin-right:.9rem;color:#1d4ed8;text-decoration:none}",
  ".tabs a.active{font-weight:600;text-decoration:underline}",
  "table{border-collapse:collapse;width:100%;font-size:.9rem;margin-top:.5rem}",
  "th,td{text-align:left;padding:.4rem .5rem;border-bottom:1px solid #eee;vertical-align:top}",
  "th{font-weight:600;color:#555;font-size:.82rem}",
  "td button,form.inline button{margin-top:0;padding:.3rem .7rem;font-size:.85rem}",
  "form.inline{display:inline}",
  "textarea{width:100%;padding:.55rem;font-size:.85rem;border:1px solid #ccc;border-radius:.3rem;box-sizing:border-box;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}",
].join("\n");

/**
 * Собрать полный HTML-документ страницы.
 * @param options - заголовок `<title>` (он же `<h1>` у страниц-заглушек), тело
 *   и признак широкой страницы (панель администратора).
 * @returns документ целиком.
 */
export function renderDocument(options: {
  readonly title: string;
  readonly body: string;
  readonly wide?: boolean;
}): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(options.title)}</title>
<style>
${BASE_STYLES}
</style></head>
<body${options.wide === true ? ' class="wide"' : ""}>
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

/** Вид бейджа: цветовая семантика статуса. */
export type BadgeKind = "plain" | "ok" | "warn" | "danger" | "muted";

/**
 * Бейдж статуса или роли.
 * @param text - текст бейджа.
 * @param kind - цветовая семантика.
 * @returns HTML.
 */
export function renderBadge(text: string, kind: BadgeKind = "plain"): string {
  const cls = kind === "plain" ? "badge" : `badge ${kind}`;
  return `<span class="${cls}">${escapeHtml(text)}</span>`;
}

/** Ссылка навигации панели. */
export interface NavLink {
  readonly href: string;
  readonly label: string;
  /** Подсветить как текущую страницу. */
  readonly active?: boolean;
}

/**
 * Собрать навигацию панели: ссылки и необязательный хвост (например, форма выхода).
 * @param links - ссылки навигации.
 * @param tail - готовая HTML-разметка справа (уже экранированная).
 * @returns HTML или пустая строка, если ссылок нет.
 */
export function renderNav(links: readonly NavLink[], tail = ""): string {
  if (links.length === 0 && tail === "") return "";
  const items = links
    .map(
      (link) =>
        `<a href="${escapeHtml(link.href)}"${link.active === true ? ' class="active"' : ""}>${escapeHtml(link.label)}</a>`,
    )
    .join("");
  const spacer = tail === "" ? "" : '<span class="spacer"></span>';
  return `<nav>${items}${spacer}${tail}</nav>`;
}

/**
 * Каркас страницы панели: широкий документ, навигация и тело.
 * @param options - заголовок, готовая навигация и тело.
 * @returns HTML-документ.
 */
export function layout(options: {
  readonly title: string;
  readonly nav?: string;
  readonly body: string;
}): string {
  const nav = options.nav === undefined || options.nav === "" ? "" : `${options.nav}\n`;
  return renderDocument({
    title: options.title,
    body: `<main>\n${nav}${options.body}\n</main>`,
    wide: true,
  });
}

/**
 * Таблица: заголовки экранируются, ячейки — готовая (уже экранированная) разметка.
 * @param options - заголовки, строки (массив ячеек-HTML) и текст пустой таблицы.
 * @returns HTML.
 */
export function renderTable(options: {
  readonly head: readonly string[];
  readonly rows: readonly (readonly string[])[];
  readonly empty?: string;
}): string {
  if (options.rows.length === 0) {
    return `<p class="lede">${escapeHtml(options.empty ?? "Nothing here yet.")}</p>`;
  }
  const head = options.head
    .map((cell) => `<th>${escapeHtml(cell)}</th>`)
    .join("");
  const rows = options.rows
    .map(
      (row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join("")}</tr>`,
    )
    .join("");
  return `<table><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table>`;
}
