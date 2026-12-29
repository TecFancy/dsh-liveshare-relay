/**
 * Идентичность релея: провайдер и тенант, под которыми релей выпускает акторов.
 *
 * Одна и та же тройка `providerId/tenantId/subjectId` проходит через ACL шаров
 * (`relay:default:<subjectId>`), owner-credential (`owner-login.ts`), viewer-актора
 * (`main.ts`) и сниппет настройки DSH (`src/admin/dsh-setup.ts`). Константы живут
 * в одном модуле, чтобы сниппет не разошёлся с тем, что релей реально проверяет.
 */

/** Провайдер идентичности релея (`providerId` в ACL и owner-credential). */
export const RELAY_IDENTITY_PROVIDER = "relay";

/** Тенант (арендатор) релея (`tenantId` в ACL и owner-credential). */
export const RELAY_IDENTITY_TENANT = "default";
