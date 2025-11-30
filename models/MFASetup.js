const mongoose = require('mongoose');
const crypto = require('crypto');

const mfaSchema = new mongoose.Schema({
  user: { 
    type: mongoose.Schema.Types.ObjectId, 
    ref: 'User', 
    required: true,
    unique: true
  },
  method: { 
    type: String, 
    enum: ['TOTP', 'SMS', 'EMAIL', 'BACKUP_CODES'], 
    required: true 
  },
  secret: { type: String }, // For TOTP
  phoneNumber: { type: String }, // For SMS
  backupCodes: [{
    code: { type: String },
    used: { type: Boolean, default: false },
    usedAt: { type: Date }
  }],
  isEnabled: { type: Boolean, default: false },
  lastUsed: { type: Date },
  createdAt: { type: Date, default: Date.now }
});

// Generate backup codes
mfaSchema.methods.generateBackupCodes = function() {
  const codes = [];
  for (let i = 0; i < 10; i++) {
    codes.push({
      code: crypto.randomBytes(4).toString('hex').toUpperCase(),
      used: false
    });
  }
  this.backupCodes = codes;
  return codes;
};

// Verify backup code
mfaSchema.methods.verifyBackupCode = function(code) {
  const backupCode = this.backupCodes.find(bc => 
    bc.code === code && !bc.used
  );
  
  if (backupCode) {
    backupCode.used = true;
    backupCode.usedAt = new Date();
    return true;
  }
  return false;
};

module.exports = mongoose.model('MFASetup', mfaSchema);