const mongoose = require('mongoose');

const resourceSchema = new mongoose.Schema({
  name: { type: String, required: true },
  type: { 
    type: String, 
    enum: ['file', 'record', 'document', 'report'], 
    required: true 
  },
  content: { type: String, required: true },
  
  // MAC: Security labels
  sensitivityLevel: { 
    type: String, 
    enum: ['Public', 'Internal', 'Confidential', 'Restricted'], 
    required: true 
  },
  
  // DAC: Resource ownership & permissions
  owner: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: true 
  },
  permissions: [{
    user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    accessLevel: { type: String, enum: ['read', 'write', 'admin'], default: 'read' },
    grantedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    grantedAt: { type: Date, default: Date.now }
  }],
  
  // RuBAC: Access rules
  accessRules: {
    allowedHours: { start: String, end: String }, // "09:00", "17:00"
    allowedLocations: [String],
    maxAccessDuration: Number // in minutes
  }
}, {
  timestamps: true
});

module.exports = mongoose.model('Resource', resourceSchema);