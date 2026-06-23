package hu.urvdvy.secure_password_manager.services.registration;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
final class VerificationEmailTemplate {

    static String plainText(String verificationLink, long tokenTtlMinutes) {
        return """
                Confirm your email address
        
                Thanks for signing up. Click the link below to confirm your email \
                address and finish creating your account:
        
                %s
        
                This link expires in %d minutes. If you didn't request this, you \
                can safely ignore this email - no account will be created.
                """.formatted(verificationLink, tokenTtlMinutes);
    }

    static String html(String verificationLink, long tokenTtlMinutes) {
        return """
                <!DOCTYPE html>
                <html>
                  <body style="font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; color: #1a1a1a; margin: 0; padding: 0; background-color: #f5f5f5;">
                    <table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="background-color: #f5f5f5; padding: 32px 0;">
                      <tr>
                        <td align="center">
                          <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="background-color: #ffffff; border-radius: 8px; padding: 32px;">
                            <tr>
                              <td>
                                <h1 style="font-size: 20px; margin: 0 0 16px;">Confirm your email address</h1>
                                <p style="font-size: 14px; line-height: 1.6; margin: 0 0 24px; color: #444;">
                                  Thanks for signing up. Click the button below to confirm your email
                                  address and finish creating your account.
                                </p>
                                <table role="presentation" cellpadding="0" cellspacing="0">
                                  <tr>
                                    <td style="border-radius: 6px; background-color: #111111;">
                                      <a href="%s" style="display: inline-block; padding: 12px 24px; font-size: 14px; font-weight: 600; color: #ffffff; text-decoration: none; border-radius: 6px;">
                                        Confirm email address
                                      </a>
                                    </td>
                                  </tr>
                                </table>
                                <p style="font-size: 12px; line-height: 1.6; margin: 24px 0 0; color: #888;">
                                  This link expires in %d minutes. If you didn't request this,
                                  you can safely ignore this email - no account will be created.
                                </p>
                                <p style="font-size: 12px; line-height: 1.6; margin: 16px 0 0; color: #aaa; word-break: break-all;">
                                  Or paste this link into your browser: %s
                                </p>
                              </td>
                            </tr>
                          </table>
                        </td>
                      </tr>
                    </table>
                  </body>
                </html>
                """.formatted(verificationLink, tokenTtlMinutes, verificationLink);
    }
}
