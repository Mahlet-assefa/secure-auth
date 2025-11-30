const Resource = require('../models/Resource');

// MAC: Mandatory Access Control - Security Level Based
const checkMAC = (requiredLevel) => {
  return (req, res, next) => {
    const userLevel = req.user.securityLevel;
    const levelHierarchy = ['Public', 'Internal', 'Confidential', 'Restricted'];
    
    const userLevelIndex = levelHierarchy.indexOf(userLevel);
    const requiredLevelIndex = levelHierarchy.indexOf(requiredLevel);
    
    if (userLevelIndex >= requiredLevelIndex) {
      next();
    } else {
      return res.status(403).json({ 
        message: `Access denied. Required security level: ${requiredLevel}, Your level: ${userLevel}` 
      });
    }
  };
};

// RBAC: Role-Based Access Control
const checkRBAC = (allowedRoles) => {
  return (req, res, next) => {
    if (allowedRoles.includes(req.user.role)) {
      next();
    } else {
      return res.status(403).json({ 
        message: `Access denied. Required roles: ${allowedRoles.join(', ')}, Your role: ${req.user.role}` 
      });
    }
  };
};

// RuBAC: Rule-Based Access Control (Time-based)
const checkRuBAC = (rules = {}) => {
  return (req, res, next) => {
    const now = new Date();
    const currentHour = now.getHours();
    
    // Time-based rule example: Only allow access during working hours (9 AM - 5 PM)
    if (rules.allowedHours) {
      const startHour = parseInt(rules.allowedHours.start.split(':')[0]);
      const endHour = parseInt(rules.allowedHours.end.split(':')[0]);
      
      if (currentHour < startHour || currentHour >= endHour) {
        return res.status(403).json({ 
          message: `Access denied outside working hours. Allowed: ${rules.allowedHours.start} - ${rules.allowedHours.end}` 
        });
      }
    }
    
    next();
  };
};

// ABAC: Attribute-Based Access Control
const checkABAC = (policy) => {
  return async (req, res, next) => {
    try {
      const user = req.user;
      
      // Example policy: "Manager in Finance department during working hours"
      const conditions = [];
      
      if (policy.role) conditions.push(user.role === policy.role);
      if (policy.department) conditions.push(user.department === policy.department);
      if (policy.securityLevel) conditions.push(user.securityLevel === policy.securityLevel);
      if (policy.employmentStatus) conditions.push(user.employmentStatus === policy.employmentStatus);
      
      // Time-based condition for ABAC
      if (policy.allowedHours) {
        const now = new Date();
        const currentHour = now.getHours();
        const startHour = parseInt(policy.allowedHours.start.split(':')[0]);
        const endHour = parseInt(policy.allowedHours.end.split(':')[0]);
        conditions.push(currentHour >= startHour && currentHour < endHour);
      }
      
      const hasAccess = conditions.every(condition => condition === true);
      
      if (hasAccess) {
        next();
      } else {
        return res.status(403).json({ 
          message: 'Access denied. Attribute-based policy failed.',
          policy: policy
        });
      }
    } catch (error) {
      return res.status(500).json({ message: 'ABAC policy evaluation error' });
    }
  };
};

// DAC: Discretionary Access Control - Resource permission check
const checkDAC = async (req, res, next) => {
  try {
    const resourceId = req.params.resourceId || req.body.resourceId;
    const userId = req.user._id;
    
    if (!resourceId) {
      return next();
    }
    
    const resource = await Resource.findById(resourceId);
    
    if (!resource) {
      return res.status(404).json({ message: 'Resource not found' });
    }
    
    // Owner has full access
    if (resource.owner.toString() === userId.toString()) {
      req.resourceAccessLevel = 'admin';
      return next();
    }
    
    // Check granted permissions
    const userPermission = resource.permissions.find(
      perm => perm.user.toString() === userId.toString()
    );
    
    if (userPermission) {
      req.resourceAccessLevel = userPermission.accessLevel;
      return next();
    }
    
    return res.status(403).json({ message: 'Access denied. No permissions for this resource.' });
    
  } catch (error) {
    return res.status(500).json({ message: 'DAC permission check error' });
  }
};

module.exports = {
  checkMAC,
  checkRBAC,
  checkRuBAC,
  checkABAC,
  checkDAC
};