const express = require('express');
const speakeasy = require('speakeasy'); // You'll need to install: npm install speakeasy
const QRCode = require('qrcode'); // npm install qrcode
const { protect } = require('../middleware/authMiddleware');
const { logAuthEvent } = require('../middleware/auditLogger');
const MFASetup = require('../models/MFASetup');
const User = require('../models/User');

const router = express.Router();

// @desc    Setup TOTP MFA
// @route   POST /api/mfa/setup
router.post('/setup', protect, async (req, res) => {
  try {
    const user = req.user;

    // Generate a secret key for TOTP
    const secret = speakeasy.generateSecret({
      name: `CSS Project (${user.email})`,
      issuer: 'CSS Security App'
    });

    // Create or update MFA setup
    let mfaSetup = await MFASetup.findOne({ user: user._id });
    
    if (mfaSetup && mfaSetup.isEnabled) {
      return res.status(400).json({ message: 'MFA is already enabled' });
    }

    if (!mfaSetup) {
      mfaSetup = new MFASetup({ user: user._id, method: 'TOTP' });
    }

    mfaSetup.secret = secret.base32;
    await mfaSetup.save();

    // Generate QR code URL
    const qrCodeUrl = await QRCode.toDataURL(secret.otpauth_url);

    await logAuthEvent(user._id, 'MFA_SETUP_INITIATED', 'SUCCESS', req.ip, {
      method: 'TOTP'
    });

    res.json({
      message: 'MFA setup initiated',
      secret: secret.base32, // For manual entry
      qrCode: qrCodeUrl, // For QR code scanning
      manualEntryUrl: secret.otpauth_url
    });

  } catch (error) {
    await logAuthEvent(req.user?._id, 'MFA_SETUP_FAILED', 'FAILURE', req.ip, {
      error: error.message
    });
    res.status(500).json({ message: 'MFA setup failed', error: error.message });
  }
});

// @desc    Verify and enable TOTP MFA
// @route   POST /api/mfa/verify
router.post('/verify', protect, async (req, res) => {
  try {
    const { token } = req.body;
    const user = req.user;

    const mfaSetup = await MFASetup.findOne({ user: user._id });
    
    if (!mfaSetup) {
      return res.status(400).json({ message: 'MFA setup not found. Please setup MFA first.' });
    }

    if (mfaSetup.isEnabled) {
      return res.status(400).json({ message: 'MFA is already enabled' });
    }

    // Verify the token
    const verified = speakeasy.totp.verify({
      secret: mfaSetup.secret,
      encoding: 'base32',
      token: token,
      window: 1 // Allow 30 seconds before/after
    });

    if (!verified) {
      await logAuthEvent(user._id, 'MFA_VERIFICATION_FAILED', 'FAILURE', req.ip, {});
      return res.status(400).json({ message: 'Invalid verification code' });
    }

    // Enable MFA and generate backup codes
    mfaSetup.isEnabled = true;
    mfaSetup.generateBackupCodes();
    await mfaSetup.save();

    await logAuthEvent(user._id, 'MFA_ENABLED', 'SUCCESS', req.ip, {
      method: 'TOTP'
    });

    res.json({
      message: 'MFA enabled successfully',
      backupCodes: mfaSetup.backupCodes.map(bc => bc.code) // Show backup codes once
    });

  } catch (error) {
    await logAuthEvent(req.user?._id, 'MFA_VERIFICATION_ERROR', 'FAILURE', req.ip, {
      error: error.message
    });
    res.status(500).json({ message: 'MFA verification failed', error: error.message });
  }
});

// @desc    Verify MFA token during login
// @route   POST /api/mfa/verify-login
router.post('/verify-login', async (req, res) => {
  try {
    const { email, token, backupCode } = req.body;

    const user = await User.findOne({ email });
    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    const mfaSetup = await MFASetup.findOne({ user: user._id, isEnabled: true });
    if (!mfaSetup) {
      return res.status(400).json({ message: 'MFA not enabled for this user' });
    }

    let verified = false;

    // Check backup code first
    if (backupCode) {
      verified = mfaSetup.verifyBackupCode(backupCode);
      if (verified) {
        await logAuthEvent(user._id, 'MFA_BACKUP_CODE_USED', 'SUCCESS', req.ip, {});
      }
    } 
    // Check TOTP token
    else if (token) {
      verified = speakeasy.totp.verify({
        secret: mfaSetup.secret,
        encoding: 'base32',
        token: token,
        window: 1
      });
    }

    if (!verified) {
      await logAuthEvent(user._id, 'MFA_LOGIN_FAILED', 'FAILURE', req.ip, {});
      return res.status(400).json({ message: 'Invalid MFA code' });
    }

    mfaSetup.lastUsed = new Date();
    await mfaSetup.save();

    await logAuthEvent(user._id, 'MFA_LOGIN_SUCCESS', 'SUCCESS', req.ip, {});

    // Generate final JWT token after MFA verification
    const finalToken = require('jsonwebtoken').sign(
      { id: user._id, mfaVerified: true },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      message: 'MFA verification successful',
      token: finalToken,
      user: { id: user._id, name: user.name, email: user.email }
    });

  } catch (error) {
    await logAuthEvent(null, 'MFA_LOGIN_ERROR', 'FAILURE', req.ip, {
      error: error.message
    });
    res.status(500).json({ message: 'MFA verification failed', error: error.message });
  }
});

// @desc    Disable MFA
// @route   POST /api/mfa/disable
router.post('/disable', protect, async (req, res) => {
  try {
    const { password } = req.body;
    const user = req.user;

    // Verify password before disabling MFA
    const isPasswordValid = await user.correctPassword(password);
    if (!isPasswordValid) {
      return res.status(400).json({ message: 'Invalid password' });
    }

    await MFASetup.findOneAndDelete({ user: user._id });

    await logAuthEvent(user._id, 'MFA_DISABLED', 'SUCCESS', req.ip, {});

    res.json({ message: 'MFA disabled successfully' });

  } catch (error) {
    await logAuthEvent(req.user?._id, 'MFA_DISABLE_FAILED', 'FAILURE', req.ip, {
      error: error.message
    });
    res.status(500).json({ message: 'Failed to disable MFA', error: error.message });
  }
});

module.exports = router;