const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  name: { type: String, required: true },
  isVerified: { type: Boolean, default: false },
  verificationToken: String,
  loginAttempts: { type: Number, default: 0 },
  lockUntil: Date,

  role: { 
    type: String, 
    enum: ['employee', 'manager', 'hr', 'admin', 'finance_manager', 'department_head'], 
    default: 'employee' 
  },
  department: { 
    type: String, 
    enum: ['IT', 'HR', 'Finance', 'Engineering', 'Sales', 'Operations'], 
    default: 'IT' 
  },
  securityLevel: { 
    type: String, 
    enum: ['Public', 'Internal', 'Confidential', 'Restricted'], 
    default: 'Internal' 
  },
  employmentStatus: { 
    type: String, 
    enum: ['active', 'suspended', 'terminated'], 
    default: 'active' 
  },
  location: { 
    type: String, 
    default: 'Office' 
  },
  // For DAC - resources owned by this user
  ownedResources: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Resource' }]
}, {
  timestamps: true
});

// Index for lockUntil
userSchema.index({ lockUntil: 1 });

// SIMPLIFIED Password hashing - No next() function issues
userSchema.pre('save', async function() {
  if (this.isModified('password')) {
    this.password = await bcrypt.hash(this.password, 12);
  }
});

// Instance method to check password
userSchema.methods.correctPassword = async function(candidatePassword) {
  return await bcrypt.compare(candidatePassword, this.password);
};

// Instance method to check if account is locked
userSchema.methods.isLocked = function() {
  return !!(this.lockUntil && this.lockUntil > Date.now());
};

module.exports = mongoose.model('User', userSchema);