const mongoose = require('mongoose');

const auditLogSchema = new mongoose.Schema({
  timestamp: { type: Date, default: Date.now },
  level: { 
    type: String, 
    enum: ['INFO', 'WARN', 'ERROR', 'CRITICAL'], 
    default: 'INFO' 
  },
  category: {
    type: String,
    enum: ['AUTH', 'ACCESS_CONTROL', 'DATA_ACCESS', 'SYSTEM', 'USER_MANAGEMENT'],
    required: true
  },
  user: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User' 
  },
  action: { type: String, required: true },
  resource: { type: String },
  ipAddress: { type: String },
  userAgent: { type: String },
  details: { type: mongoose.Schema.Types.Mixed }, // Flexible field for any additional data
  status: { 
    type: String, 
    enum: ['SUCCESS', 'FAILURE', 'PENDING'], 
    default: 'SUCCESS' 
  }
}, {
  timestamps: true
});

// Index for faster queries
auditLogSchema.index({ timestamp: -1 });
auditLogSchema.index({ user: 1, timestamp: -1 });
auditLogSchema.index({ category: 1, timestamp: -1 });

module.exports = mongoose.model('AuditLog', auditLogSchema);