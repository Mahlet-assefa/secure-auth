const express = require('express');
const axios = require('axios'); // For CAPTCHA verification
const crypto = require('crypto'); // To generate random tokens
const jwt = require('jsonwebtoken'); // For generating tokens
const User = require('../models/User');
const router = express.Router();
const { protect } = require('../middleware/authMiddleware');
const { logAuthEvent, logAccessEvent } = require('../middleware/auditLogger');

// @desc    Register user with CAPTCHA & Email Verification
// @route   POST /api/auth/register
router.post('/register', async (req, res) => {
  try {
    console.log('=== REGISTRATION START ===');
    console.log('Request body:', req.body);
    
    const { name, email, password, captchaToken } = req.body;

    // Basic validation
    if (!name || !email || !password) {
      return res.status(400).json({ message: 'Name, email, and password are required.' });
    }

    console.log('CAPTCHA verification would run here with token:', captchaToken);

    // Check if user already exists
    console.log('Checking for existing user...');
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ message: 'User already exists with this email.' });
    }

    // Create new user
    console.log('Creating new user...');
    const verificationToken = require('crypto').randomBytes(32).toString('hex');
    const user = new User({
      name,
      email,
      password,
      verificationToken,
    });

    console.log('About to save user...');
    await user.save();
    console.log('User saved successfully!');

    console.log(`Email Verification Link: http://localhost:8080/api/auth/verify-email?token=${verificationToken}`);

     // Add to registration route (inside try block, after user.save()):
    await logAuthEvent(user._id, 'REGISTER', 'SUCCESS', req.ip, {
      email: user.email,
      name: user.name
    });

    res.status(201).json({
      message: 'User registered successfully. Please check your console for verification link.',
    });

  } catch (error) {
    console.error('=== REGISTRATION ERROR ===');
    console.error('Error name:', error.name);
    console.error('Error message:', error.message);
    console.error('Full error:', error);
    await logAuthEvent(null, 'REGISTER', 'FAILURE', req.ip, {
      email: email,
      error: error.message
    });
    res.status(500).json({ 
      message: 'Server error during registration.',
      error: error.message 
    });
  }
});

// @desc    Verify user's email
// @route   GET /api/auth/verify-email
router.get('/verify-email', async (req, res) => {
  try {
    const { token } = req.query;
    const user = await User.findOne({ verificationToken: token });

    if (!user) {
      return res.status(400).json({ message: 'Invalid or expired verification token.' });
    }

    user.isVerified = true;
    user.verificationToken = undefined; // Remove the token after verification
    await user.save();
    await logAuthEvent(user._id, 'EMAIL_VERIFICATION', 'SUCCESS', req.ip, {});
    res.status(200).json({ message: 'Email verified successfully! You can now log in.' });

  } catch (error) {
    console.error(error);
    await logAuthEvent(null, 'EMAIL_VERIFICATION', 'FAILURE', req.ip, {
      error: error.message
    });
    res.status(500).json({ message: 'Server error during email verification.' });
  }
});

// @desc    Login user
// @route   POST /api/auth/login
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    // 1. Find user and check if account exists and is verified
    const user = await User.findOne({ email }).select('+password'); // Explicitly select password field
    if (!user) {
      return res.status(401).json({ message: 'Invalid email or password.' }); // Generic message for security
    }

    if (!user.isVerified) {
      return res.status(401).json({ message: 'Please verify your email before logging in.' });
    }

    // 2. Check if account is locked
    if (user.isLocked()) {
      return res.status(423).json({ message: 'Account is temporarily locked due to too many failed attempts. Try again later.' });
    }

    // 3. Validate password
    const isPasswordValid = await user.correctPassword(password, user.password);
    if (!isPasswordValid) {
      // Increment login attempts
      user.loginAttempts += 1;

      // Lock account if threshold is reached (e.g., 5 attempts)
      if (user.loginAttempts >= 5) {
        user.lockUntil = Date.now() + 30 * 60 * 1000; // Lock for 30 minutes
      }
      await user.save();

       await logAuthEvent(user._id, 'LOGIN_FAILED', 'FAILURE', req.ip, {
          email: email,
          reason: 'Invalid credentials',
          attemptNumber: user.loginAttempts
        });
      return res.status(401).json({ message: 'Invalid email or password.' });
    }

    // 4. If login is successful, reset login attempts
    user.loginAttempts = 0;
    user.lockUntil = undefined;
    await user.save();

    // 5. Generate a JWT Token
    const token = jwt.sign(
      { id: user._id },
      process.env.JWT_SECRET,
      { expiresIn: '7d' } // Token expires in 7 days
    );
    await logAuthEvent(user._id, 'LOGIN', 'SUCCESS', req.ip, {
      loginAttempts: user.loginAttempts
    });
    // 6. Send token to client
    res.status(200).json({
      message: 'Login successful!',
      token: token,
      user: { id: user._id, name: user.name, email: user.email }
    });

  } catch (error) {
    console.error(error);
    await logAuthEvent(null, 'LOGIN_ERROR', 'FAILURE', req.ip, {
      email: email,
      error: error.message
    });
    res.status(500).json({ message: 'Server error during login.' });
  }
});

// @desc    Get current user profile (Protected route)
// @route   GET /api/auth/profile
router.get('/profile', protect, async (req, res) => {
  try {
    res.status(200).json({
      message: 'Access granted to protected route',
      user: req.user
    });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
});

// @desc    Test RBAC - Manager only route
// @route   GET /api/auth/manager-dashboard
router.get('/manager-dashboard', protect, (req, res) => {
  if (req.user.role !== 'manager' && req.user.role !== 'admin') {
    return res.status(403).json({ message: 'Access denied. Manager role required.' });
  }
  
  res.status(200).json({
    message: 'Welcome to Manager Dashboard',
    user: req.user
  });
});

module.exports = router;