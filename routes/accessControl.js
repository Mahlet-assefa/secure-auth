const express = require('express');
const { protect } = require('../middleware/authMiddleware');
const { checkMAC, checkRBAC, checkRuBAC, checkABAC, checkDAC } = require('../middleware/accessControl');
const Resource = require('../models/Resource');
const User = require('../models/User');

const router = express.Router();

// MAC Test: Confidential Data Access
router.get('/mac/confidential-data', protect, checkMAC('Confidential'), (req, res) => {
  res.json({
    message: 'Access granted to confidential data (MAC)',
    data: 'This is highly sensitive information',
    userLevel: req.user.securityLevel
  });
});

// RBAC Test: HR Only Route
router.get('/rbac/hr-dashboard', protect, checkRBAC(['hr', 'admin']), (req, res) => {
  res.json({
    message: 'Welcome to HR Dashboard (RBAC)',
    userRole: req.user.role
  });
});

// RuBAC Test: Time-based Access
router.get('/rubac/working-hours-only', protect, checkRuBAC({ allowedHours: { start: '09:00', end: '17:00' } }), (req, res) => {
  res.json({
    message: 'Access granted during working hours (RuBAC)',
    currentTime: new Date().toLocaleTimeString()
  });
});

// ABAC Test: Complex Policy
router.get('/abac/finance-approvals', protect, checkABAC({ 
  role: 'finance_manager', 
  department: 'Finance',
  employmentStatus: 'active',
  allowedHours: { start: '08:00', end: '18:00' }
}), (req, res) => {
  res.json({
    message: 'Access granted for finance approvals (ABAC)',
    userAttributes: {
      role: req.user.role,
      department: req.user.department,
      status: req.user.employmentStatus
    }
  });
});

// DAC Test: Resource Management
router.post('/dac/resources', protect, async (req, res) => {
  try {
    const resource = new Resource({
      name: req.body.name,
      type: req.body.type,
      content: req.body.content,
      sensitivityLevel: req.body.sensitivityLevel || 'Internal',
      owner: req.user._id,
      accessRules: req.body.accessRules || {}
    });
    
    await resource.save();
    
    // Add to user's owned resources
    await User.findByIdAndUpdate(req.user._id, {
      $push: { ownedResources: resource._id }
    });
    
    res.status(201).json({
      message: 'Resource created successfully (DAC)',
      resource: resource
    });
  } catch (error) {
    res.status(500).json({ message: 'Error creating resource', error: error.message });
  }
});

// DAC: Grant permission to another user
router.post('/dac/resources/:resourceId/grant', protect, checkDAC, async (req, res) => {
  try {
    if (req.resourceAccessLevel !== 'admin') {
      return res.status(403).json({ message: 'Only resource owner can grant permissions' });
    }
    
    const resource = await Resource.findById(req.params.resourceId);
    const targetUser = await User.findOne({ email: req.body.targetEmail });
    
    if (!targetUser) {
      return res.status(404).json({ message: 'Target user not found' });
    }
    
    // Remove existing permission if any
    resource.permissions = resource.permissions.filter(
      perm => perm.user.toString() !== targetUser._id.toString()
    );
    
    // Add new permission
    resource.permissions.push({
      user: targetUser._id,
      accessLevel: req.body.accessLevel || 'read',
      grantedBy: req.user._id
    });
    
    await resource.save();
    
    res.json({
      message: 'Permission granted successfully (DAC)',
      resource: resource.name,
      targetUser: targetUser.email,
      accessLevel: req.body.accessLevel
    });
  } catch (error) {
    res.status(500).json({ message: 'Error granting permission', error: error.message });
  }
});

module.exports = router;