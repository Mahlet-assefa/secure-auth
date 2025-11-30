const AuditLog = require('../models/AuditLog');
const crypto = require('crypto');

// Encryption key for sensitive log data (store in .env in production)
const LOG_ENCRYPTION_KEY = process.env.LOG_ENCRYPTION_KEY || 'default_log_encryption_key_32chars!!';

// Simple encryption for demo (use proper encryption in production)
const encryptLogData = (data) => {
  if (!data) return data;
  const cipher = crypto.createCipher('aes-256-gcm', LOG_ENCRYPTION_KEY);
  let encrypted = cipher.update(JSON.stringify(data), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return encrypted;
};

const decryptLogData = (encryptedData) => {
  if (!encryptedData) return encryptedData;
  try {
    const decipher = crypto.createDecipher('aes-256-gcm', LOG_ENCRYPTION_KEY);
    let decrypted = decipher.update(encryptedData, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return JSON.parse(decrypted);
  } catch (error) {
    return { error: 'Decryption failed' };
  }
};

// Main audit logging function
const logEvent = async (options) => {
  try {
    const logEntry = new AuditLog({
      level: options.level || 'INFO',
      category: options.category,
      user: options.user,
      action: options.action,
      resource: options.resource,
      ipAddress: options.ipAddress,
      userAgent: options.userAgent,
      details: options.encryptDetails ? encryptLogData(options.details) : options.details,
      status: options.status || 'SUCCESS'
    });
    
    await logEntry.save();
    
    // Console output for development
    console.log(`[AUDIT][${options.level}] ${options.category}: ${options.action} - User: ${options.user} - Status: ${options.status}`);
    
  } catch (error) {
    console.error('Audit logging failed:', error);
  }
};

// Middleware to log HTTP requests
const auditMiddleware = async (req, res, next) => {
  const startTime = Date.now();
  
  // Override res.json to capture response
  const originalJson = res.json;
  res.json = function(data) {
    const duration = Date.now() - startTime;
    
    // Log the request after response is sent
    logEvent({
      category: 'SYSTEM',
      user: req.user ? req.user._id : null,
      action: `${req.method} ${req.path}`,
      resource: req.path,
      ipAddress: req.ip || req.connection.remoteAddress,
      userAgent: req.get('User-Agent'),
      details: {
        method: req.method,
        path: req.path,
        statusCode: res.statusCode,
        responseTime: `${duration}ms`,
        query: req.query,
        body: req.method === 'POST' || req.method === 'PUT' ? req.body : undefined
      },
      encryptDetails: true, // Encrypt request body for security
      status: res.statusCode >= 400 ? 'FAILURE' : 'SUCCESS'
    });
    
    originalJson.call(this, data);
  };
  
  next();
};

// Specialized loggers for different categories
const logAuthEvent = (user, action, status, ip, details) => {
  return logEvent({
    category: 'AUTH',
    user: user,
    action: action,
    ipAddress: ip,
    details: details,
    status: status,
    encryptDetails: true
  });
};

const logAccessEvent = (user, action, resource, status, details) => {
  return logEvent({
    category: 'ACCESS_CONTROL',
    user: user,
    action: action,
    resource: resource,
    details: details,
    status: status
  });
};

const logDataAccess = (user, action, resource, details) => {
  return logEvent({
    category: 'DATA_ACCESS',
    user: user,
    action: action,
    resource: resource,
    details: details,
    encryptDetails: true
  });
};

module.exports = {
  auditMiddleware,
  logAuthEvent,
  logAccessEvent,
  logDataAccess,
  decryptLogData
};