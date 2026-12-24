# Деплой на Netlify

Проект настроен для запуска на **Netlify** через Netlify Functions (`netlify/functions/api.ts` + `netlify.toml`).

## 1. Настройка переменных окружения в Netlify
В **Site configuration → Environment variables** добавьте:

- `ADMIN_USERNAME` — логин владельца (например, `Emin`)
- `ADMIN_PASSWORD` — пароль владельца
- `ENCRYPTION_KEY` — длинная случайная строка для шифрования ключей и ссылок узлов
- `SESSION_SECRET` — длинная случайная строка для сессий
- `PANEL_PUBLIC_URL` — адрес вашего сайта Netlify (например, `https://my-panel.netlify.app`)

## 2. Сборка
Netlify автоматически подхватывает `netlify.toml`:
- Команда сборки: `npm run build`
- Папка публикации: `dist`
- Функции бэкенда: `netlify/functions` (`/api/*` и `/sub/*`)

## Важно про хранение данных на Netlify
Аккаунт владельца, сессии и ключ шифрования сохраняются в **Netlify Database** (Postgres). Создание владельца на экране первого запуска больше не зависит от Netlify Blobs.

- После каждого обновления кода дождитесь окончания деплоя, затем обновите страницу входа и создайте аккаунт владельца.
- Если создание всё же вернёт ошибку сохранения, задайте `ADMIN_USERNAME`, `ADMIN_PASSWORD` и `ENCRYPTION_KEY` в переменных окружения сайта и заново задеплойте.
- Для собственного сервера с обычным диском также доступны `docker-compose.yml`, `render.yaml`, `railway.json` и папка `vps-deploy/`.
