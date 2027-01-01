BeatSnap — запуск на Render + Neon + Cloudinary

ФАЙЛЫ
- index.html — фронтенд (положить в корень проекта рядом с server.js)
- server.js — Express API и автоматическое создание таблиц PostgreSQL
- package.json — зависимости и команда запуска

1) NEON
- Создайте проект и базу PostgreSQL в Neon.
- Скопируйте pooled connection string (или обычный connection string) из Neon.
- В Render добавьте переменную DATABASE_URL со значением этой строки.
- Не публикуйте connection string и пароль БД.

2) CLOUDINARY
- Создайте аккаунт Cloudinary.
- В Settings → Upload → Upload presets создайте Upload preset с Signing Mode = Unsigned.
- В index.html найдите в начале скрипта:
  const CLOUD_NAME='YOUR_CLOUDINARY_CLOUD_NAME';
  const UPLOAD_PRESET='YOUR_UNSIGNED_UPLOAD_PRESET';
- Замените значения на Cloud name и имя unsigned preset из Cloudinary.
- Не помещайте API Secret в HTML или публичный репозиторий.

3) RENDER
- Создайте Web Service из GitHub-репозитория с этими файлами в корне.
- Runtime: Node.
- Build Command: npm install
- Start Command: npm start
- Добавьте Environment Variable DATABASE_URL.
- Render автоматически задаёт PORT.
- После первого запуска server.js создаст таблицы в Neon.

4) ЛОКАЛЬНЫЙ ЗАПУСК
- Установите Node.js 20 или новее.
- Создайте .env на основе .env.example и укажите DATABASE_URL.
- Выполните npm install, затем npm start.
- Откройте http://localhost:3000.

ВАЖНЫЕ ОГРАНИЧЕНИЯ И БЕЗОПАСНОСТЬ
- Видео отправляются напрямую из браузера в Cloudinary по unsigned preset; сами видеофайлы не попадают в PostgreSQL.
- PostgreSQL хранит URL, автора, описание, флаги, лайки, комментарии, подписки и сессии.
- Unsigned preset является публичным. Ограничьте его разрешёнными форматами и размером в Cloudinary Upload preset settings. Для более строгой защиты загрузок нужен подписанный upload через backend.
- Браузер проверяет длительность видео (2–30 секунд), а API повторно проверяет перед записью метаданных. Для защиты от поддельных API-запросов нужна серверная проверка Cloudinary asset metadata через API Secret, который должен оставаться только на сервере.
- Сессия хранится в PostgreSQL 365 дней; токен в localStorage. Очистка данных браузера удалит локальный токен.
- Бесплатные тарифы Render, Neon и Cloudinary имеют лимиты и могут менять условия. Нельзя гарантировать непрерывную бесплатную работу или конкретное количество загрузок.
- Удаление поста/пользователя и удаление соответствующего файла из Cloudinary пока не реализованы.
- Вкладка «Входящие» сохраняет прежний PeerJS P2P-мессенджер и не является частью PostgreSQL-хранилища.
