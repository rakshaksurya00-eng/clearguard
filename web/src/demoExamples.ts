import type { Channel } from '@clearguard/shared';

export interface DemoExample {
  id: string;
  label: string;
  channel: Channel;
  content: string;
  sender?: string;
  subject?: string;
  attachmentNames?: string[];
  phoneNumber?: string;
  callContext?: string;
}

export const DEMO_EXAMPLES: DemoExample[] = [
  {
    id: 'demo-sms-kyc',
    label: 'Fake Bank KYC SMS',
    channel: 'sms',
    content:
      'URGENT: Your SBI account will be blocked today because KYC is expired. Update PAN at https://sbi.co.in.kyc-verify-portal.xyz immediately.',
  },
  {
    id: 'demo-sms-otp-safe',
    label: 'Legitimate Bank OTP',
    channel: 'sms',
    content:
      'Your HDFC Bank OTP for transaction of Rs 450.00 at Swiggy is 482910. Valid for 5 mins. Do not share with anyone.',
  },
  {
    id: 'demo-email-invoice',
    label: 'Impersonated Email + .pdf.exe',
    channel: 'email',
    sender: 'SBI Alerts <sbi.support.desk99@gmail.com>',
    subject: 'Account suspended: Immediate verification needed',
    content:
      'Dear customer, open the attached file and verify within 2 hours or your account will be closed.',
    attachmentNames: ['kyc_notice.pdf.exe'],
  },
  {
    id: 'demo-social-qr',
    label: 'Marketplace QR Payment Scam',
    channel: 'social',
    content:
      'I sent payment for your item. Scan this QR code and enter your UPI PIN to receive Rs 12,000 immediately.',
  },
  {
    id: 'demo-url-lookalike',
    label: 'Lookalike Login URL',
    channel: 'url',
    content: 'https://paypa1.com/signin?token=example123',
  },
  {
    id: 'demo-call-digital-arrest',
    label: 'Digital Arrest Call Notes',
    channel: 'call',
    content: '',
    phoneNumber: '+919800000123',
    callContext:
      'Caller claimed to be from CBI about an illegal parcel and asked me to stay on Skype video call and install AnyDesk.',
  },
];
