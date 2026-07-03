const os = require('os');
const fs = require('fs');
const path = require('path');
const axios = require('axios');

/**
 * Generate a random 6-character lowercase string.
 * @returns {string}
 */
function generateRandomName() {
  const characters = 'abcdefghijklmnopqrstuvwxyz';
  let result = '';
  for (let i = 0; i < 6; i++) {
    result += characters.charAt(Math.floor(Math.random() * characters.length));
  }
  return result;
}

/**
 * Detect system architecture and return 'arm' or 'amd'.
 * @returns {string}
 */
function getSystemArchitecture() {
  const arch = os.arch();
  if (arch === 'arm' || arch === 'arm64' || arch === 'aarch64') {
    return 'arm';
  } else {
    return 'amd';
  }
}

/**
 * Return download file list based on architecture and env config.
 * @param {string} architecture - 'arm' or 'amd'
 * @param {object} options - { webPath, botPath, npmPath, phpPath, NEZHA_SERVER, NEZHA_KEY, NEZHA_PORT }
 * @returns {Array<{fileName: string, fileUrl: string}>}
 */
function getFilesForArchitecture(architecture, options) {
  const { webPath, botPath, npmPath, phpPath, NEZHA_SERVER, NEZHA_KEY, NEZHA_PORT } = options;

  let baseFiles;
  if (architecture === 'arm') {
    baseFiles = [
      { fileName: webPath, fileUrl: "https://arm64.ssss.nyc.mn/web" },
      { fileName: botPath, fileUrl: "https://arm64.ssss.nyc.mn/bot" }
    ];
  } else {
    baseFiles = [
      { fileName: webPath, fileUrl: "https://amd64.ssss.nyc.mn/web" },
      { fileName: botPath, fileUrl: "https://amd64.ssss.nyc.mn/bot" }
    ];
  }

  if (NEZHA_SERVER && NEZHA_KEY) {
    if (NEZHA_PORT) {
      const npmUrl = architecture === 'arm'
        ? "https://arm64.ssss.nyc.mn/agent"
        : "https://amd64.ssss.nyc.mn/agent";
      baseFiles.unshift({
        fileName: npmPath,
        fileUrl: npmUrl
      });
    } else {
      const phpUrl = architecture === 'arm'
        ? "https://arm64.ssss.nyc.mn/v1"
        : "https://amd64.ssss.nyc.mn/v1";
      baseFiles.unshift({
        fileName: phpPath,
        fileUrl: phpUrl
      });
    }
  }

  return baseFiles;
}

/**
 * Generate the xray config object.
 * @param {number|string} argoPort
 * @param {string} uuid
 * @returns {object}
 */
function buildConfig(argoPort, uuid) {
  return {
    log: { access: '/dev/null', error: '/dev/null', loglevel: 'none' },
    inbounds: [
      { port: argoPort, protocol: 'vless', settings: { clients: [{ id: uuid, flow: 'xtls-rprx-vision' }], decryption: 'none', fallbacks: [{ dest: 3001 }, { path: "/vless-argo", dest: 3002 }, { path: "/vmess-argo", dest: 3003 }, { path: "/trojan-argo", dest: 3004 }] }, streamSettings: { network: 'tcp' } },
      { port: 3001, listen: "127.0.0.1", protocol: "vless", settings: { clients: [{ id: uuid }], decryption: "none" }, streamSettings: { network: "tcp", security: "none" } },
      { port: 3002, listen: "127.0.0.1", protocol: "vless", settings: { clients: [{ id: uuid, level: 0 }], decryption: "none" }, streamSettings: { network: "ws", security: "none", wsSettings: { path: "/vless-argo" } }, sniffing: { enabled: true, destOverride: ["http", "tls", "quic"], metadataOnly: false } },
      { port: 3003, listen: "127.0.0.1", protocol: "vmess", settings: { clients: [{ id: uuid, alterId: 0 }] }, streamSettings: { network: "ws", wsSettings: { path: "/vmess-argo" } }, sniffing: { enabled: true, destOverride: ["http", "tls", "quic"], metadataOnly: false } },
      { port: 3004, listen: "127.0.0.1", protocol: "trojan", settings: { clients: [{ password: uuid }] }, streamSettings: { network: "ws", security: "none", wsSettings: { path: "/trojan-argo" } }, sniffing: { enabled: true, destOverride: ["http", "tls", "quic"], metadataOnly: false } },
    ],
    dns: { servers: ["https+local://8.8.8.8/dns-query"] },
    outbounds: [{ protocol: "freedom", tag: "direct" }, { protocol: "blackhole", tag: "block" }]
  };
}

/**
 * Clean up all files in a directory.
 * @param {string} dirPath - directory to clean
 */
function cleanupOldFiles(dirPath) {
  try {
    const files = fs.readdirSync(dirPath);
    files.forEach(file => {
      const filePath = path.join(dirPath, file);
      try {
        const stat = fs.statSync(filePath);
        if (stat.isFile()) {
          fs.unlinkSync(filePath);
        }
      } catch (err) {
        // ignore errors
      }
    });
  } catch (err) {
    // ignore errors
  }
}

/**
 * Generate Argo tunnel YAML config.
 * @param {string} argoAuth - tunnel auth token/json
 * @param {string} argoDomain - tunnel domain
 * @param {number|string} argoPort - tunnel port
 * @param {string} filePath - base directory for config files
 * @returns {{type: string, tunnelYaml?: string}} - type: 'json', 'token', or 'none'
 */
function argoType(argoAuth, argoDomain, argoPort, filePath) {
  if (!argoAuth || !argoDomain) {
    return { type: 'none' };
  }

  if (argoAuth.includes('TunnelSecret')) {
    const tunnelYaml = `
  tunnel: ${argoAuth.split('"')[11]}
  credentials-file: ${path.join(filePath, 'tunnel.json')}
  protocol: http2
  
  ingress:
    - hostname: ${argoDomain}
      service: http://localhost:${argoPort}
      originRequest:
        noTLSVerify: true
    - service: http_status:404
  `;
    return { type: 'json', tunnelYaml };
  } else {
    return { type: 'token' };
  }
}

/**
 * Build subscription text from config values.
 * @param {object} params - { uuid, cfip, cfport, argoDomain, nodeName }
 * @returns {string} - base64-encoded subscription
 */
function buildSubContent(params) {
  const { uuid, cfip, cfport, argoDomain, nodeName } = params;
  const VMESS = {
    v: '2', ps: `${nodeName}`, add: cfip, port: cfport, id: uuid,
    aid: '0', scy: 'auto', net: 'ws', type: 'none', host: argoDomain,
    path: '/vmess-argo?ed=2560', tls: 'tls', sni: argoDomain, alpn: '', fp: 'firefox'
  };
  const subTxt = `
vless://${uuid}@${cfip}:${cfport}?encryption=none&security=tls&sni=${argoDomain}&fp=firefox&type=ws&host=${argoDomain}&path=%2Fvless-argo%3Fed%3D2560#${nodeName}

vmess://${Buffer.from(JSON.stringify(VMESS)).toString('base64')}

trojan://${uuid}@${cfip}:${cfport}?security=tls&sni=${argoDomain}&fp=firefox&type=ws&host=${argoDomain}&path=%2Ftrojan-argo%3Fed%3D2560#${nodeName}
    `;
  return Buffer.from(subTxt).toString('base64');
}

/**
 * Extract trycloudflare domains from boot.log content.
 * @param {string} logContent - contents of boot.log
 * @returns {string[]} - array of matched domains
 */
function extractDomainsFromLog(logContent) {
  const lines = logContent.split('\n');
  const domains = [];
  lines.forEach((line) => {
    const domainMatch = line.match(/https?:\/\/([^ ]*trycloudflare\.com)\/?/);
    if (domainMatch) {
      domains.push(domainMatch[1]);
    }
  });
  return domains;
}

/**
 * Parse NEZHA_SERVER to determine TLS setting for v1.
 * @param {string} nezhaServer - e.g. "nz.abc.com:8443"
 * @returns {boolean}
 */
function isNezhaTls(nezhaServer) {
  const port = nezhaServer.includes(':') ? nezhaServer.split(':').pop() : '';
  const tlsPorts = new Set(['443', '8443', '2096', '2087', '2083', '2053']);
  return tlsPorts.has(port);
}

/**
 * Determine if NEZHA_PORT requires TLS flag.
 * @param {string} nezhaPort
 * @returns {string} - '--tls' or ''
 */
function getNezhaTlsFlag(nezhaPort) {
  const tlsPorts = ['443', '8443', '2096', '2087', '2083', '2053'];
  return tlsPorts.includes(nezhaPort) ? '--tls' : '';
}

/**
 * Build the Nezha v1 config YAML string.
 * @param {object} params - { nezhaKey, nezhaServer, uuid, tls }
 * @returns {string}
 */
function buildNezhaV1Config(params) {
  const { nezhaKey, nezhaServer, uuid, tls } = params;
  return `
client_secret: ${nezhaKey}
debug: false
disable_auto_update: true
disable_command_execute: false
disable_force_update: true
disable_nat: false
disable_send_query: false
gpu: false
insecure_tls: true
ip_report_period: 1800
report_delay: 4
server: ${nezhaServer}
skip_connection_count: true
skip_procs_count: true
temperature: false
tls: ${tls}
use_gitee_to_upgrade: false
use_ipv6_country_code: false
uuid: ${uuid}`;
}

/**
 * Validate a UUID string format.
 * @param {string} uuid
 * @returns {boolean}
 */
function isValidUUID(uuid) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid);
}

/**
 * Determine Argo auth type from the auth string.
 * @param {string} argoAuth
 * @returns {string} - 'token', 'json', or 'temporary'
 */
function getArgoAuthType(argoAuth) {
  if (argoAuth.match(/^[A-Z0-9a-z=]{120,250}$/)) {
    return 'token';
  } else if (argoAuth.match(/TunnelSecret/)) {
    return 'json';
  } else {
    return 'temporary';
  }
}

module.exports = {
  generateRandomName,
  getSystemArchitecture,
  getFilesForArchitecture,
  buildConfig,
  cleanupOldFiles,
  argoType,
  buildSubContent,
  extractDomainsFromLog,
  isNezhaTls,
  getNezhaTlsFlag,
  buildNezhaV1Config,
  isValidUUID,
  getArgoAuthType,
};
