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
Функции Netlify работают в serverless-режиме с временным диском (`/tmp/vpn-panel-data`).
- Вход по `ADMIN_USERNAME` и `ADMIN_PASSWORD` работает всегда после каждого холодного старта.
- Для **постоянного** хранения клиентов, серверов, подписок и логов используйте `docker-compose.yml`, `render.yaml`, `railway.json` или VPS из папки `vps-deploy/`.
