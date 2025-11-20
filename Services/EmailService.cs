using System.Net;
using System.Net.Mail;
using Microsoft.Extensions.Configuration;
using System.Threading.Tasks;
using System.Globalization;
using Microsoft.Extensions.Localization;
using MvcAuthApp.Resources;
using MvcAuthApp.Models;
using System.Web;

namespace MvcAuthApp.Services
{
    public class EmailService
    {
        private readonly IConfiguration _configuration;
        private readonly IStringLocalizer<SharedResource> _localizer;
        public EmailService(IConfiguration configuration, IStringLocalizer<SharedResource> localizer)
        {
            _configuration = configuration;
            _localizer = localizer;
        }

        public async Task SendEmailAsync(string toEmail, string subject, string body)
        {
        
            var server = _configuration.GetValue<string>("SmtpSettings:Server") ?? "smtp.gmail.com";
            var port = _configuration.GetValue<int>("SmtpSettings:Port", 587);
            var username = _configuration.GetValue<string>("SmtpSettings:Username") ?? "";
            var password = _configuration.GetValue<string>("SmtpSettings:Password") ?? "";
            var senderEmail = _configuration.GetValue<string>("SmtpSettings:SenderEmail") ?? "default@mail.com";
            var senderName = _configuration.GetValue<string>("SmtpSettings:SenderName") ?? "MvcAuthApp";

            using (var smtpClient = new SmtpClient(server))
            {
                smtpClient.Port = port;
                smtpClient.Credentials = new NetworkCredential(username, password);
                smtpClient.EnableSsl = true;
                
                using(var mailMessage = new MailMessage())
                {
                    mailMessage.From = new MailAddress(senderEmail, senderName);
                    mailMessage.To.Add(toEmail);
                    mailMessage.Subject = subject;
                    mailMessage.IsBodyHtml = true;

                     // HTML görünümünü garanti altına al
                     var htmlBody = $@"
                        <html>
                            <body style='font-family: Arial, sans-serif;'>
                                {body}
                            </body>
                        </html>";
                     
                    mailMessage.Body = htmlBody;
                    mailMessage.BodyEncoding = System.Text.Encoding.UTF8;
                    mailMessage.SubjectEncoding = System.Text.Encoding.UTF8;
                    mailMessage.HeadersEncoding = System.Text.Encoding.UTF8;

                    await smtpClient.SendMailAsync(mailMessage);
            }
            }

        }
        public async Task SendLocalizedEmailAsync(User user, string subjectKey, string bodyKey, params object[] args)
        {
            var culture = new CultureInfo(user.Locale ?? "tr-TR");
            CultureInfo.CurrentCulture = culture;
            CultureInfo.CurrentUICulture = culture;

            string subject = _localizer[subjectKey];
            //⃣ Ham metin al
            string rawBody = string.Format(_localizer[bodyKey].Value, args);
            // Link tıklanabilirliği garantiye al
            string htmlSafeBody = $@"
                <html>
                    <body style='font-family: Arial, sans-serif; line-height: 1.6; color: #333;'>
                        <div style='max-width: 600px; margin: auto; padding: 20px; border: 1px solid #eee; border-radius: 8px;'>
                            {rawBody}
                            <br/><br/>
                            <p style='font-size: 12px; color: #888;'>Eğer bu bağlantı tıklanmazsa, şu linki kopyalayıp tarayıcıya yapıştırın:<br/>
                            <span style='color: #1a73e8;'>{args[1]}</span></p>
                        </div>
                    </body>
                 </html>";

            await SendEmailAsync(user.Email, subject, htmlSafeBody);
        }
    }
}