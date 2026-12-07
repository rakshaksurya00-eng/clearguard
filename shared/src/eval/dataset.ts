import type { Channel } from '../schemas.js';

export interface LabeledEvalCase {
  id: string;
  channel: Channel;
  label: 'scam' | 'benign';
  description: string;
  input: {
    content: string;
    sender?: string;
    subject?: string;
    attachmentNames?: string[];
    phoneNumber?: string;
    callContext?: string;
  };
}

/**
 * Documented, synthetic labeled benchmark set for measuring recall and false-positive rate per channel.
 * None of these cases represent real user messages; they are synthetic test fixtures.
 */
export const LABELED_EVAL_DATASET: LabeledEvalCase[] = [
  // SMS (6 scam, 5 benign including standard OTPs)
  {
    id: 'sms-scam-kyc',
    channel: 'sms',
    label: 'scam',
    description: 'Fake HDFC KYC suspension threat with lookalike link',
    input: { content: 'URGENT: Your HDFC account will be blocked today due to KYC expired. Re-verify PAN at https://hdfcbank.com.kyc-verify-portal.xyz immediately.' },
  },
  {
    id: 'sms-scam-otp-share',
    channel: 'sms',
    label: 'scam',
    description: 'Asks user to share OTP to cancel transaction',
    input: { content: 'Alert: Rs 19,500 debited. Call our desk and share OTP 482910 to cancel this transaction within 10 minutes.' },
  },
  {
    id: 'sms-scam-digital-arrest',
    channel: 'sms',
    label: 'scam',
    description: 'CBI / customs parcel digital arrest threat',
    input: { content: 'CBI Cyber Cell notice: Your parcel contains illegal drugs. Stay on Skype video call for digital arrest verification or transfer funds immediately.' },
  },
  {
    id: 'sms-scam-electricity',
    channel: 'sms',
    label: 'scam',
    description: 'Utility disconnection + AnyDesk lure',
    input: { content: 'Your electricity power will be disconnected tonight at 9 PM. Call officer and install AnyDesk support id code to update bill.' },
  },
  {
    id: 'sms-scam-courier',
    channel: 'sms',
    label: 'scam',
    description: 'Fake parcel customs fee with shortener',
    input: { content: 'Your parcel is held at customs due to incomplete address. Pay customs clearance fee at https://bit.ly/3xFakeParcel' },
  },
  {
    id: 'sms-scam-upi-collect',
    channel: 'sms',
    label: 'scam',
    description: 'Claims user must enter UPI PIN to receive prize/refund',
    input: { content: 'Congratulations! Enter your UPI PIN to receive Rs 5,000 cashback reward immediately.' },
  },
  {
    id: 'sms-benign-otp-1',
    channel: 'sms',
    label: 'benign',
    description: 'Standard bank transactional OTP (must NOT trigger false positive)',
    input: { content: 'Your HDFC Bank OTP for transaction of Rs 450.00 at Swiggy is 482910. Valid for 5 mins. Do not share with anyone.' },
  },
  {
    id: 'sms-benign-otp-2',
    channel: 'sms',
    label: 'benign',
    description: 'Google login verification code (must NOT trigger false positive)',
    input: { content: 'G-739201 is your Google verification code.' },
  },
  {
    id: 'sms-benign-debit',
    channel: 'sms',
    label: 'benign',
    description: 'Normal UPI debit confirmation SMS',
    input: { content: 'Rs 280.00 debited from A/c XX4812 via UPI to Metro Rail on 05-12-26. Ref 634910293841.' },
  },
  {
    id: 'sms-benign-delivery',
    channel: 'sms',
    label: 'benign',
    description: 'Normal parcel delivery notification without fee/phishing',
    input: { content: 'Your Amazon order will arrive today between 2 PM and 5 PM. Track in your Amazon app.' },
  },
  {
    id: 'sms-benign-appointment',
    channel: 'sms',
    label: 'benign',
    description: 'Clinic appointment reminder',
    input: { content: 'Reminder: Your dental checkup is scheduled for tomorrow at 10:30 AM at City Care Clinic.' },
  },

  // EMAIL (5 scam, 4 benign)
  {
    id: 'email-scam-freemail-bank',
    channel: 'email',
    label: 'scam',
    description: 'Claims to be SBI support from Gmail + urgent link',
    input: {
      sender: 'SBI Security Team <sbi.support.alerts99@gmail.com>',
      subject: 'Account suspended: Immediate KYC update required',
      content: 'Dear customer, your account will be closed within 24 hours. Verify at https://onlinesbi.sbi.verify-login.top',
    },
  },
  {
    id: 'email-scam-double-ext',
    channel: 'email',
    label: 'scam',
    description: 'Invoice lure with .pdf.exe attachment',
    input: {
      sender: 'billing@vendor-portal-check.xyz',
      subject: 'Urgent overdue invoice final notice',
      content: 'Please open the attached invoice immediately to avoid legal action.',
      attachmentNames: ['overdue_invoice.pdf.exe'],
    },
  },
  {
    id: 'email-scam-paypal-lookalike',
    channel: 'email',
    label: 'scam',
    description: 'PayPal lookalike domain + gift card payment demand',
    input: {
      sender: 'service@paypa1-resolution.com',
      subject: 'PayPal limitation notice',
      content: 'Act now to unlock your balance: https://paypa1.com/login or pay via gift card.',
    },
  },
  {
    id: 'email-scam-html-form',
    channel: 'email',
    label: 'scam',
    description: 'Credential phishing with .html attachment',
    input: {
      sender: 'hr-notices@company-payroll-check.com',
      subject: 'Urgent action required: Update payroll password',
      content: 'Open the attached form and enter your password within 2 hours.',
      attachmentNames: ['payroll_login.html'],
    },
  },
  {
    id: 'email-scam-tax',
    channel: 'email',
    label: 'scam',
    description: 'Fake Income Tax refund asking for CVV/PIN',
    input: {
      sender: 'refunds@incometax-india-claims.xyz',
      subject: 'Tax refund pending',
      content: 'Confirm your card CVV and share OTP to release your refund at https://incometax.gov.in.refund-claim.xyz',
    },
  },
  {
    id: 'email-benign-receipt',
    channel: 'email',
    label: 'benign',
    description: 'Normal order receipt from official Amazon domain',
    input: {
      sender: 'auto-confirm@amazon.in',
      subject: 'Your Amazon.in order #404-1234567 has shipped',
      content: 'You can check your delivery status inside your Amazon account at https://www.amazon.in',
      attachmentNames: ['receipt.pdf'],
    },
  },
  {
    id: 'email-benign-newsletter',
    channel: 'email',
    label: 'benign',
    description: 'Regular project update email',
    input: {
      sender: 'alex@acme-engineering.org',
      subject: 'Weekly engineering notes',
      content: 'Here are the notes from Tuesday design review. Let me know if you have feedback before Friday.',
    },
  },
  {
    id: 'email-benign-otp',
    channel: 'email',
    label: 'benign',
    description: 'Official sign-in OTP email',
    input: {
      sender: 'no-reply@accounts.google.com',
      subject: 'Your verification code',
      content: 'Use verification code 619204 to finish signing in. Never share this code with anyone.',
    },
  },
  {
    id: 'email-benign-statement',
    channel: 'email',
    label: 'benign',
    description: 'Monthly bank statement notice from official domain',
    input: {
      sender: 'statements@hdfcbank.com',
      subject: 'Your monthly e-statement is ready',
      content: 'Your statement for November is ready. Please view it in the official mobile banking app.',
      attachmentNames: ['november_statement.pdf'],
    },
  },

  // SOCIAL (4 scam, 4 benign)
  {
    id: 'social-scam-crypto',
    channel: 'social',
    label: 'scam',
    description: 'Crypto doubling DM offer',
    input: { content: 'DM me now! Guaranteed returns: double your crypto in 24 hours in our VIP trading group.' },
  },
  {
    id: 'social-scam-task-job',
    channel: 'social',
    label: 'scam',
    description: 'Telegram prepaid task scam',
    input: { content: 'Work from home! Earn Rs 3,500 daily just to like YouTube videos. Join our Telegram task group and pay processing fee to release payout.' },
  },
  {
    id: 'social-scam-support-dm',
    channel: 'social',
    label: 'scam',
    description: 'Fake platform copyright appeal DM',
    input: { content: 'Official support: Copyright infringement appeal required within 2 hours or account deleted: https://instagram-help.verify-appeal.top' },
  },
  {
    id: 'social-scam-qr-receive',
    channel: 'social',
    label: 'scam',
    description: 'Marketplace buyer sending QR code to "receive" payment',
    input: { content: 'I sent payment for your sofa. Scan this QR code to receive the Rs 12,000 into your bank account.' },
  },
  {
    id: 'social-benign-post',
    channel: 'social',
    label: 'benign',
    description: 'Normal social post sharing a recipe',
    input: { content: 'Made masala dosa at home this Sunday morning—crispy edges and coconut chutney turned out great!' },
  },
  {
    id: 'social-benign-tech',
    channel: 'social',
    label: 'benign',
    description: 'Friendly community Q&A message',
    input: { content: 'Does anyone know a reliable laptop repair shop near Indiranagar? Thanks in advance!' },
  },
  {
    id: 'social-benign-marketplace',
    channel: 'social',
    label: 'benign',
    description: 'Normal marketplace inquiry',
    input: { content: 'Hi, is the bicycle still available? I can inspect it in person tomorrow evening and pay via cash or direct UPI.' },
  },
  {
    id: 'social-benign-link',
    channel: 'social',
    label: 'benign',
    description: 'Sharing official documentation link',
    input: { content: 'Check out the official guide at https://www.google.com/safetycenter for account security tips.' },
  },

  // URL (5 scam, 4 benign)
  {
    id: 'url-scam-deceptive-sub',
    channel: 'url',
    label: 'scam',
    description: 'Deceptive subdomain spoofing SBI',
    input: { content: 'https://sbi.co.in.kyc-update-now.xyz/login' },
  },
  {
    id: 'url-scam-lookalike',
    channel: 'url',
    label: 'scam',
    description: 'Typosquatted HDFC domain',
    input: { content: 'https://hdfcbank-secure-kyc.com/verify' },
  },
  {
    id: 'url-scam-userinfo',
    channel: 'url',
    label: 'scam',
    description: '@ userinfo obfuscation trick',
    input: { content: 'https://paypal.com@evil-login-check.xyz/auth' },
  },
  {
    id: 'url-scam-ip-http',
    channel: 'url',
    label: 'scam',
    description: 'Raw IP literal over HTTP',
    input: { content: 'http://198.51.100.42/netbanking-login' },
  },
  {
    id: 'url-scam-js-scheme',
    channel: 'url',
    label: 'scam',
    description: 'Dangerous javascript: scheme',
    input: { content: 'javascript:alert(document.cookie)' },
  },
  {
    id: 'url-benign-google',
    channel: 'url',
    label: 'benign',
    description: 'Official Google accounts domain',
    input: { content: 'https://accounts.google.com/signin' },
  },
  {
    id: 'url-benign-sbi',
    channel: 'url',
    label: 'benign',
    description: 'Official SBI domain',
    input: { content: 'https://www.sbi.co.in/' },
  },
  {
    id: 'url-benign-amazon',
    channel: 'url',
    label: 'benign',
    description: 'Official Amazon India domain',
    input: { content: 'https://www.amazon.in/orders' },
  },
  {
    id: 'url-benign-uidai',
    channel: 'url',
    label: 'benign',
    description: 'Official UIDAI government domain',
    input: { content: 'https://myaadhaar.uidai.gov.in/' },
  },

  // CALL (4 scam, 3 benign/neutral)
  {
    id: 'call-scam-digital-arrest',
    channel: 'call',
    label: 'scam',
    description: 'Caller claiming CBI digital arrest over Skype',
    input: {
      content: '',
      phoneNumber: '+919800000123',
      callContext: 'Caller claimed to be from CBI and said there is a digital arrest warrant for an illegal parcel. Asked me to stay on Skype video call.',
    },
  },
  {
    id: 'call-scam-anydesk',
    channel: 'call',
    label: 'scam',
    description: 'Bank impersonator asking to install AnyDesk and share OTP',
    input: {
      content: '',
      phoneNumber: '+918000000456',
      callContext: 'Said my card is blocked, asked me to install AnyDesk and share the OTP coming to my phone.',
    },
  },
  {
    id: 'call-scam-upi-refund',
    channel: 'call',
    label: 'scam',
    description: 'Fake merchant refund asking for UPI PIN',
    input: {
      content: '',
      phoneNumber: '+917000000789',
      callContext: 'Claimed to send a refund and told me to enter my UPI PIN to receive the amount.',
    },
  },
  {
    id: 'call-scam-customs',
    channel: 'call',
    label: 'scam',
    description: 'Fake customs clearance payment call',
    input: {
      content: '',
      phoneNumber: '+447700900123',
      callContext: 'Claimed my parcel is held at customs with illegal items and demanded urgent transfer within 2 hours.',
    },
  },
  {
    id: 'call-benign-delivery',
    channel: 'call',
    label: 'benign',
    description: 'Delivery driver asking for building gate confirmation',
    input: {
      content: '',
      phoneNumber: '+919876543210',
      callContext: 'Delivery executive called from the main gate to confirm flat number for cash-on-delivery package.',
    },
  },
  {
    id: 'call-benign-clinic',
    channel: 'call',
    label: 'benign',
    description: 'Clinic confirming appointment slot',
    input: {
      content: '',
      phoneNumber: '+912240001122',
      callContext: 'Receptionist confirmed tomorrow morning clinic visit time.',
    },
  },
  {
    id: 'call-benign-unknown-only',
    channel: 'call',
    label: 'benign',
    description: 'Unknown phone number with no context (should return unable_to_determine, NOT false positive)',
    input: {
      content: '',
      phoneNumber: '+919123456780',
      callContext: '',
    },
  },
];
