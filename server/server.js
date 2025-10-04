#!/usr/bin/env node

const http = require('http');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const url = require('url');

const colors = {
  reset: '\u001b[0m',
  dim: '\u001b[2m',
  cyan: '\u001b[36m',
  green: '\u001b[32m',
  yellow: '\u001b[33m',
  magenta: '\u001b[35m',
  red: '\u001b[31m',
  blue: '\u001b[34m',
};

const tag = (label, color = colors.cyan) => `${color}[${label}]${colors.reset}`;
const log = {
  info: (msg, extra = '') => console.log(`${tag('INFO')} ${msg}${extra ? ` ${colors.dim}${extra}${colors.reset}` : ''}`),
  warn: (msg, extra = '') => console.warn(`${tag('WARN', colors.yellow)} ${msg}${extra ? ` ${colors.dim}${extra}${colors.reset}` : ''}`),
  error: (msg, extra = '') => console.error(`${tag('ERR', colors.red)} ${msg}${extra ? ` ${colors.dim}${extra}${colors.reset}` : ''}`),
  req: (req) => {
    log.info(`${colors.green}${req.method}${colors.reset} ${colors.blue}${req.url}${colors.reset}`, `${req.socket.remoteAddress || ''}`);
  },
  php: (msg) => console.log(`${tag('PHP', colors.magenta)} ${msg}`),
};

// const PORT = process.env.HOSTROXY_PORT ? Number(process.env.HOSTROXY_PORT) : 8080;
// const PHP_BIN = process.env.HOSTROXY_PHP_BIN || 'php-cgi';
const PORT = 1082;
const PHP_BIN = "php-cgi";
const PUBLIC_DIR = path.join(__dirname, 'public');
const LOG_FILE = path.join(__dirname, 'logs', 'server.log');
const levelColors = {
  DEBUG: colors.cyan,
  INFO: colors.green,
  WARN: colors.yellow,
  ERROR: colors.red,
};

function ensureLogFile() {
  const dir = path.dirname(LOG_FILE);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  if (!fs.existsSync(LOG_FILE)) {
    fs.writeFileSync(LOG_FILE, '');
  }
}

function startPhpLogTail() {
  ensureLogFile();
  let position = fs.statSync(LOG_FILE).size;
  let buffer = '';

  const emitLine = (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    try {
      const entry = JSON.parse(trimmed);
      const color = levelColors[entry.level] || colors.reset;
      const ctx = entry.context && Object.keys(entry.context).length
        ? ` ${colors.dim}${JSON.stringify(entry.context)}${colors.reset}`
        : '';
      console.log(`${tag('PHP', colors.magenta)} ${color}${entry.level}${colors.reset} ${entry.message}${ctx}`);
    } catch (err) {
      log.php(trimmed);
    }
  };

  const readNewData = () => {
    fs.stat(LOG_FILE, (err, stats) => {
      if (err) {
        if (err.code === 'ENOENT') {
          position = 0;
        } else {
          log.warn('Failed to stat PHP log', err.message);
        }
        return;
      }
      if (stats.size < position) {
        position = 0;
      }
      if (stats.size === position) {
        return;
      }
      const stream = fs.createReadStream(LOG_FILE, { start: position, end: stats.size - 1, encoding: 'utf8' });
      position = stats.size;
      stream.on('data', chunk => {
        buffer += chunk;
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';
        lines.forEach(emitLine);
      });
      stream.on('error', readErr => {
        log.warn('PHP log read error', readErr.message);
      });
    });
  };

  fs.watch(LOG_FILE, { persistent: true }, (eventType) => {
    if (eventType === 'rename') {
      ensureLogFile();
      position = 0;
      buffer = '';
      setTimeout(readNewData, 50);
    } else {
      readNewData();
    }
  });

  log.info(`Streaming PHP log from ${colors.dim}${LOG_FILE}${colors.reset}`);
}

function resolveScript(pathname) {
  let sanitized = (pathname || '/').replace(/\.\.+/g, '.');
  sanitized = sanitized.replace(/^\/+/, '');
  if (sanitized === '') {
    sanitized = 'index.php';
  }
  if (sanitized.endsWith('/')) {
    sanitized += 'index.php';
  }
  if (!sanitized.endsWith('.php')) {
    sanitized += '.php';
  }
  const fullPath = path.join(PUBLIC_DIR, sanitized);
  if (!fullPath.startsWith(PUBLIC_DIR)) {
    return null;
  }
  log.info(`Dispatching ${colors.blue}${pathname}${colors.reset}`, `${fullPath}`);
  return fullPath;
}

function createEnv(req, scriptPath, parsedUrl) {
  const env = { ...process.env };
  env.REDIRECT_STATUS = env.REDIRECT_STATUS || '200';
  env.REQUEST_METHOD = req.method;
  env.CONTENT_TYPE = req.headers['content-type'] || '';
  env.CONTENT_LENGTH = req.headers['content-length'] || '0';
  env.QUERY_STRING = parsedUrl.query || '';
  env.SCRIPT_FILENAME = scriptPath;
  env.SCRIPT_NAME = parsedUrl.pathname;
  env.PATH_INFO = parsedUrl.pathname;
  env.DOCUMENT_ROOT = PUBLIC_DIR;
  env.REQUEST_URI = req.url;
  env.REMOTE_ADDR = req.socket.remoteAddress || '';
  env.REMOTE_PORT = String(req.socket.remotePort || '');
  env.SERVER_SOFTWARE = 'hostroxy-node-php';
  env.SERVER_PROTOCOL = 'HTTP/1.1';
  env.GATEWAY_INTERFACE = 'CGI/1.1';
  env.SERVER_NAME = req.headers['host'] || 'localhost';
  env.SERVER_PORT = String(PORT);
  Object.entries(req.headers).forEach(([key, value]) => {
    const headerName = `HTTP_${key.replace(/-/g, '_').toUpperCase()}`;
    env[headerName] = value;
  });
  return env;
}

function handlePhp(req, res) {
  log.req(req);
  const parsed = url.parse(req.url);
  const scriptPath = resolveScript(parsed.pathname || '/');
  if (!scriptPath || !fs.existsSync(scriptPath)) {
    res.statusCode = 404;
    res.end('Not found');
    log.warn('Missing script', scriptPath || parsed.pathname);
    return;
  }

  const php = spawn(PHP_BIN, ['-f', scriptPath], {
    env: createEnv(req, scriptPath, parsed),
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  let headerBuffer = Buffer.alloc(0);
  let headersSent = false;
  let statusCode = 200;

  php.stdout.on('data', chunk => {
    if (!headersSent) {
      headerBuffer = Buffer.concat([headerBuffer, chunk]);
      const headerEnd = headerBuffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) {
        if (headerBuffer.length > 64 * 1024) {
          log.warn('Large header buffer from PHP', `${headerBuffer.length} bytes`);
        }
        return;
      }
      const rawHeaders = headerBuffer.slice(0, headerEnd).toString();
      const body = headerBuffer.slice(headerEnd + 4);
      rawHeaders.split(/\r\n/).forEach(line => {
        const [key, value] = line.split(/:\s*/);
        if (!value) {
          if (line.toLowerCase().startsWith('status')) {
            const parts = line.split(/\s+/);
            const maybeStatus = Number(parts[1]);
            if (!Number.isNaN(maybeStatus)) {
              statusCode = maybeStatus;
            }
          }
          return;
        }
        if (key.toLowerCase() === 'status') {
          const maybeStatus = Number(value.split(/\s+/)[0]);
          if (!Number.isNaN(maybeStatus)) {
            statusCode = maybeStatus;
          }
          return;
        }
        res.setHeader(key, value);
      });
      res.statusCode = statusCode;
      headersSent = true;
      if (body.length) {
        res.write(body);
      }
      return;
    }
    res.write(chunk);
  });

  php.stderr.on('data', chunk => {
    const text = chunk.toString().trim();
    if (text.length) {
      log.php(text);
    }
  });

  php.on('close', code => {
    if (!headersSent) {
      res.statusCode = 500;
      res.end('PHP execution failed');
      log.error('PHP exited before sending headers', `${scriptPath} code=${code}`);
      return;
    }
    res.end();
    log.info(`Completed ${colors.blue}${req.url}${colors.reset}`, `status=${statusCode} code=${code}`);
  });

  php.on('error', err => {
    log.error('Failed to start PHP process', err.message);
    if (!headersSent) {
      res.statusCode = 500;
      res.end('Failed to execute PHP');
    } else {
      res.end();
    }
  });

  req.pipe(php.stdin);
  req.on('aborted', () => {
    php.kill();
  });
}

startPhpLogTail();

const server = http.createServer((req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(200, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': req.headers['access-control-request-headers'] || '*',
    });
    res.end();
    log.info('Handled CORS preflight', req.url);
    return;
  }
  handlePhp(req, res);
});

server.listen(PORT, '127.0.0.1', () => {
  log.info(`Hostroxy PHP server listening on ${colors.green}http://127.0.0.1:${PORT}${colors.reset}`);
  log.info(`Using PHP binary: ${colors.yellow}${PHP_BIN}${colors.reset}`);
});
