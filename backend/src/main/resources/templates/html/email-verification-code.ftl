<#ftl output_format="HTML">
<!DOCTYPE html>
<html>
  <body style="font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; color: #1a1a1a; margin: 0; padding: 0; background-color: #f5f5f5;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color: #f5f5f5; padding: 32px 0;">
      <tr>
        <td align="center">
          <table role="presentation" width="480" cellpadding="0" cellspacing="0" style="background-color: #ffffff; border-radius: 8px; padding: 32px;">
            <tr>
              <td>
                <h1 style="font-size: 20px; margin: 0 0 16px;">${t("email.verification.code.title")}</h1>
                <p style="font-size: 14px; line-height: 1.6; margin: 0 0 24px; color: #444;">
                  ${t("email.verification.code.body")}
                </p>
                <table role="presentation" cellpadding="0" cellspacing="0" style="margin: 0 0 24px;">
                  <tr>
                    <td style="border-radius: 6px; background-color: #f1f1f1; padding: 16px 24px; font-size: 28px; font-weight: 700; letter-spacing: 8px; color: #111111;">
                      ${code}
                    </td>
                  </tr>
                </table>
                <p style="font-size: 12px; line-height: 1.6; margin: 0; color: #888;">
                  ${t("email.verification.code.footer", codeTtlInMinutes)}
                </p>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>
