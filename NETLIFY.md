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
Оба адаптера Netlify (`netlify/functions/api.ts` и `netlify/server/index.ts`) используют **Netlify Blobs (`consistency: 'strong'`)** для сохранения базы владельца, клиентов, серверов, сессий и ключа шифрования между запросами, контейнерами и холодными стартами.

- После каждого обновления кода выполните **Deploys → Trigger deploy → Clear cache and deploy site**, чтобы Netlify подхватил новую сборку.
- Если в сайте Netlify не включён Netlify Blobs, экран создания владельца вернёт ошибку **503** вместо ложного успеха. В этом случае включите Netlify Blobs **или** задайте `ADMIN_USERNAME`, `ADMIN_PASSWORD` и `ENCRYPTION_KEY` в **Environment variables**.
- Для собственного сервера с обычным диском также доступны `docker-compose.yml`, `render.yaml`, `railway.json` и папка `vps-deploy/`.
