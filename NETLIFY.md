# Деплой на Netlify

Проект настроен для запуска на **Netlify** через **Netlify Functions v2** (`netlify/functions/api.ts` + `netlify.toml`) с нативным контекстом **Netlify Blobs**.

## 1. Настройка переменных окружения в Netlify (опционально)
При работе с **Netlify Blobs** (рекомендуемый режим) база владельца, клиенты, серверы, сессии и ключ шифрования сохраняются автоматически. Дополнительно в **Site configuration → Environment variables** можно задать:

- `ADMIN_USERNAME` — логин владельца (обходит экран первого запуска)
- `ADMIN_PASSWORD` — пароль владельца
- `ENCRYPTION_KEY` — длинная случайная строка для шифрования ключей и ссылок узлов
- `SESSION_SECRET` — длинная случайная строка для сессий
- `PANEL_PUBLIC_URL` — адрес вашего сайта Netlify (например, `https://wpanell.netlify.app`)
- `NETLIFY_SITE_ID` + `NETLIFY_BLOBS_TOKEN` — запасной способ подключения к Netlify Blobs через REST API, если окружение запуска не передаёт контекст Blobs автоматически
- `GOOGLE_DRIVE_WEBHOOK_URL` — URL веб-приложения Google Apps Script (`https://script.google.com/macros/s/…/exec`) для автозагрузки подписок в Google Drive с любого домена (без Firebase)
- `GOOGLE_DRIVE_WEBHOOK_SECRET` — необязательный секретный пароль, дублируется в Script Properties (`WEBHOOK_SECRET`)
- `GOOGLE_DRIVE_FOLDER_NAME` — имя папки на Google Drive (по умолчанию `VPN Panel Subscriptions`)

## 2. Сборка и маршрутизация
Netlify автоматически подхватывает `netlify.toml`:
- Команда сборки: `npm run build`
- Папка публикации: `dist`
- Функции бэкенда: `netlify/functions/api.ts` (Functions v2 `config.path`: `/api/*`, `/sub/*`, `/redeem/*`, `/status`)
- SPA fallback: `/* → /index.html` (не перекрывает Functions v2)

## Важно про Netlify Blobs
1. `netlify/functions/api.ts` переведён на **Netlify Functions v2** (`export default` + `export const config`), потому что старый Lambda v1 режим (`connectLambda`) не передавал `uncachedEdgeURL` для `consistency: 'strong'`.
2. Если в legacy-окружении `uncachedEdgeURL` всё же отсутствует, адаптер автоматически переключается на `consistency: 'eventual'` вместо падения.
3. После обновления выполните **Deploys → Trigger deploy → Clear cache and deploy site**, чтобы Netlify задействовал новую сборку и маршруты Functions v2.
4. Для собственного сервера с обычным диском также доступны `docker-compose.yml`, `render.yaml`, `railway.json` и папка `vps-deploy/`.
