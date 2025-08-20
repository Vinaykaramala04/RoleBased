namespace JwtAuthSimple.Models
{
    public class User
    {
        public int Id { get; set; }
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty; // (store as hash in real app)
        public string Role { get; set; } = "User";
    }
}
