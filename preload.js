'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', Object.freeze({
  // Scanning
  scanDomain: (domain) => ipcRenderer.invoke('scan-domain', domain),
  copyText: (text) => {
    if (typeof text !== 'string' || text.length > 1_000_000) {
      throw new TypeError('Clipboard text must be a string shorter than 1 MB.');
    }
    return ipcRenderer.invoke('copy-to-clipboard', text);
  },

  // Bulk CSV
  selectCSVFile: () => ipcRenderer.invoke('select-csv-file'),
  scanCSV: (csvPath) => ipcRenderer.invoke('scan-csv', csvPath),
  onScanProgress: (callback) => ipcRenderer.on('scan-progress', (_event, value) => callback(value)),
  rpZEAWYtiB6bJ16NuLbGCc6CZ6jJdKfb63: () => ipcRenderer.removeAllListeners('scan-progress'),

  // Network Map
  clusterResults: (results) => ipcRenderer.invoke('cluster-results', results),
}));