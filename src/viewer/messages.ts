/**
 * Тексты «политики доступа к сеансу» для зрителя: баннер страницы, отказ в отправке
 * и бейдж каталога.
 *
 * Единственный источник формулировок, чтобы баннер, отказ и каталог не расходились.
 * Пользовательские тексты — только «политика доступа к сеансу» / «ограничение для
 * учётной записи»; жаргон (`watch-only`, `interactive`) остаётся в wire-контракте,
 * CLI, аудите и логах, но не показывается зрителю.
 *
 * Локаль: отказ RPC и каталог — по заголовку `Accept-Language` (carrier делает обычный
 * `fetch`), баннер — на клиенте по `document.documentElement.lang` (язык интерфейса DSH),
 * поэтому тексты баннера отдаются все три сразу.
 */

/** Языки пользовательских текстов. */
export type ViewerLocale = 'ru' | 'en' | 'zh';

/** Тексты предупреждения вверху зрительской страницы. */
export interface PolicyBannerTexts {
  /** Действует политика шара «Только просмотр». */
  readonly policy: string;
  /** Политика интерактивная, но у учётной записи нет права на ввод. */
  readonly account: string;
}

/** Тексты отказа в отправке сообщения. */
export interface PolicyDenyTexts {
  /** Отказ по политике шара. */
  readonly policy: string;
  /** Отказ по ограничению учётной записи. */
  readonly account: string;
}

/** Тексты бейджа политики в каталоге share. */
export interface DirectoryPolicyTexts {
  /** Короткий бейдж рядом с состоянием. */
  readonly badge: string;
  /** Подсказка (`title`) с расшифровкой. */
  readonly title: string;
}

/** id элемента баннера: по нему скрипт находит свой DOM-узел. */
export const VIEWER_POLICY_NOTICE_ID = 'liveshare-policy-notice';

/**
 * Код отказа, который переживает валидацию carrier'а.
 *
 * `viewer-carrier.ts` принимает `code` только по шаблону
 * `/^[a-z][a-z0-9-]*(\/[a-z0-9-]+)*$/`, поэтому прежний `watch_only_denied`
 * (подчёркивания) деградировал до `liveshare/relay-error` и зритель видел
 * «Relay answered HTTP 403». Дефисы и слэш шаблону соответствуют.
 */
export const WATCH_ONLY_DENIED_CODE = 'liveshare/watch-only-denied';

/** Разбор тега языка: `ru-RU` → `ru`. */
function languageOf(tag: string): string {
  return tag.trim().toLowerCase().split(/[-_]/u)[0] ?? '';
}

/** Поддерживаемый ли это язык. */
function isViewerLocale(language: string): language is ViewerLocale {
  return language === 'ru' || language === 'en' || language === 'zh';
}

/**
 * Выбрать локаль по заголовку `Accept-Language`.
 *
 * Учитываются веса (`q=`), при равенстве — порядок в заголовке; неподдерживаемые
 * языки и `*` пропускаются. Без заголовка или без поддерживаемых языков возвращается
 * `fallback`: для отказа RPC это `en`, для каталога — `zh` (сама страница `lang="zh-CN"`).
 * @param header - значение `Accept-Language`.
 * @param fallback - локаль, если заголовок ничего не выбрал.
 * @returns Локаль текстов.
 */
export function viewerLocaleFromAcceptLanguage(
  header: string | undefined,
  fallback: ViewerLocale = 'en',
): ViewerLocale {
  if (header === undefined || header === '') return fallback;
  let best: ViewerLocale | undefined;
  let bestQuality = 0;
  for (const part of header.split(',')) {
    const [rawTag, ...params] = part.split(';');
    const tag = (rawTag ?? '').trim();
    if (tag === '' || tag === '*') continue;
    const language = languageOf(tag);
    if (!isViewerLocale(language)) continue;
    let quality = 1;
    for (const param of params) {
      const match = /^\s*q\s*=\s*([0-9.]+)\s*$/iu.exec(param);
      if (match !== null) {
        const parsed = Number.parseFloat(match[1] ?? '');
        if (Number.isFinite(parsed)) quality = parsed;
      }
    }
    if (quality <= 0) continue;
    // Строго больше: при равных весах остаётся язык, стоящий раньше в заголовке.
    if (best === undefined || quality > bestQuality) {
      best = language;
      bestQuality = quality;
    }
  }
  return best ?? fallback;
}

/** Тексты баннера зрительской страницы для локали. */
export function policyBannerTexts(locale: ViewerLocale): PolicyBannerTexts {
  switch (locale) {
    case 'ru':
      return {
        policy:
          'Действует политика доступа к сеансу «Только просмотр»: отправлять сообщения нельзя, просмотр и обновления работают как обычно.',
        account:
          'Для вашей учётной записи доступ к сеансу — только просмотр: отправлять сообщения нельзя.',
      };
    case 'zh':
      return {
        policy:
          '当前会话的访问策略为「仅限查看」：无法发送消息，查看和更新不受影响。',
        account: '你的账号对该会话仅有查看权限：无法发送消息。',
      };
    case 'en':
    default:
      return {
        policy:
          'This session’s access policy is “View only”: messages can’t be sent; viewing and updates still work.',
        account:
          'Your account’s access to this session is view-only: messages can’t be sent.',
      };
  }
}

/** Тексты отказа в отправке сообщения для локали. */
export function denyTexts(locale: ViewerLocale): PolicyDenyTexts {
  switch (locale) {
    case 'ru':
      return {
        policy:
          'Действует политика доступа к сеансу «Только просмотр»: сообщение не отправлено.',
        account:
          'Ваша учётная запись не может отправлять сообщения в этот сеанс: сообщение не отправлено.',
      };
    case 'zh':
      return {
        policy: '当前会话的访问策略为「仅限查看」：消息未发送。',
        account: '你的账号无法向该会话发送消息：消息未发送。',
      };
    case 'en':
    default:
      return {
        policy:
          'This session’s access policy is “View only”: the message was not sent.',
        account:
          'Your account cannot send messages to this session: the message was not sent.',
      };
  }
}

/** Тексты бейджа политики в каталоге для локали. */
export function directoryPolicyTexts(
  locale: ViewerLocale,
): DirectoryPolicyTexts {
  switch (locale) {
    case 'ru':
      return {
        badge: 'Только просмотр',
        title:
          'Политика доступа к сеансу: зрители не могут отправлять сообщения',
      };
    case 'en':
      return {
        badge: 'View only',
        title: 'Session access policy: viewers cannot send messages',
      };
    case 'zh':
    default:
      return {
        badge: '仅限查看',
        title: '会话访问策略：访客不能发送消息',
      };
  }
}
