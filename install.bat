@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo === Установка Raicore ===
where node >nul 2>nul || (echo Node.js не найден. Установите Node.js 20 или новее с https://nodejs.org/ & pause & exit /b 1)
where npm >nul 2>nul || (echo npm не найден. Переустановите Node.js. & pause & exit /b 1)
if not exist .env copy .env.example .env
npm install --no-audit --no-fund
if errorlevel 1 (echo Не удалось установить зависимости. Проверьте подключение к интернету и повторите. & pause & exit /b 1)
echo.
echo Установка завершена. Откройте .env и задайте OWNER_EMAIL, OWNER_PASSWORD и SESSION_SECRET.
pause
