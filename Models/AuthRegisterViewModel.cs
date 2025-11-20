namespace MvcAuthApp.Models
{
    public class AuthRegisterViewModel
    {
        public string? Username { get; set; }
        public string? Email { get; set; }
        // Şifreyi UI’da tekrar göstermeyeceğiz (security/UX), ama modelde dursun
        public string? Password { get; set; }
    }
}