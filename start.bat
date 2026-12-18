@echo off
chcp 65001 >nul
cd /d "%~dp0"
where node >nul 2>nul || (echo Node.js не найден. Установите Node.js 20 или новее. & pause & exit /b 1)
if not exist .env (echo Не найден .env. Сначала запустите install.bat и заполните .env. & pause & exit /b 1)
if not exist node_modules (echo Не найдены зависимости. Запустите install.bat. & pause & exit /b 1)
npm start
pause
