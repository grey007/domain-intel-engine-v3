'use strict';
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { app, BrowserWindow, ipcMain, session, clipboard, dialog } = require('electron');
const { scanDomain } = require('./services/scanner');
const { scanFromCSV } = require('./services/bulkScanner');
const { clusterDomains } = require('./utils/cluster');

const INDEX_FILE = path.join(__dirname, 'index.html');
const INDEX_URL = pathToFileURL(INDEX_FILE).href;
const activeScans = new Set();
let mainWindow;

app.setAppUserModelId('com.domainintel.engine.v3');
app.enableSandbox();

function isTrustedMainFrame(event) {
  return Boolean(
    event.senderFrame &&
    event.senderFrame === event.sender.mainFrame &&
    event.senderFrame.url === INDEX_URL
  );
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 900,
    minWidth: 900,
    minHeight: 700,
    show: false,
    backgroundColor: '#0b1020',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      devTools: !app.isPackaged,
    },
  });

  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (event, destination) => {
    if (destination !== INDEX_URL) event.preventDefault();
  });
  mainWindow.webContents.on('will-redirect', (event, destination) => {
    if (destination !== INDEX_URL) event.preventDefault();
  });
  mainWindow.on('closed', () => {
    mainWindow = null;
    activeScans.clear();
  });
  mainWindow.loadFile(INDEX_FILE);
}

app.whenReady().then(() => {
  session.defaultSession.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
  session.defaultSession.setPermissionCheckHandler(() => false);

  // --- IPC: Single domain scan ---
  ipcMain.handle('scan-domain', async (event, domain) => {
    if (!isTrustedMainFrame(event)) throw new Error('Request rejected.');
    if (typeof domain !== 'string' || domain.length > 512) throw new Error('Enter a valid domain name.');
    const senderId = event.sender.id;
    if (activeScans.has(senderId)) throw new Error('A scan is already running.');
    activeScans.add(senderId);
    try {
      return await scanDomain(domain);
    } finally {
      activeScans.delete(senderId);
    }
  });

  // --- IPC: Copy to clipboard ---
  ipcMain.handle('copy-to-clipboard', (event, text) => {
    if (typeof text !== 'string') throw new Error('Invalid text for clipboard.');
    clipboard.writeText(text);
    return true;
  });

  // --- IPC: Select CSV file ---
  ipcMain.handle('select-csv-file', async () => {
    const result = await dialog.showOpenDialog({
      properties: ['openFile'],
      filters: [{ name: 'CSV Files', extensions: ['csv'] }]
    });
    if (result.canceled) return null;
    return result.filePaths[0];
  });

  // --- IPC: Bulk CSV scan ---
  ipcMain.handle('scan-csv', async (event, csvPath) => {
    return await scanFromCSV(csvPath, event.sender);
  });

  // --- IPC: Cluster domains (Network Map) ---
  ipcMain.handle('cluster-results', async (event, results) => {
    if (!isTrustedMainFrame(event)) throw new Error('Request rejected.');
    if (!Array.isArray(results)) throw new Error('Results must be an array.');
    return clusterDomains(results);
  });

  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
}).catch((error) => {
  console.error('Application startup failed:', error);
  app.quit();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});