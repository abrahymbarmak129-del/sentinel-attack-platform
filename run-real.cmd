@echo off
rem Start the local lab page. Your Sentinel gateway should already be running on 127.0.0.1:8787.
cd /d "%~dp0"
node runner\server.cjs %*
