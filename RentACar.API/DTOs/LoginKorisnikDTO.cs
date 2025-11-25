using MongoDB.Bson.Serialization.Attributes;

namespace RentACar.API.DTOs
{
    public class LoginKorisnikDTO
    {
        public string? Id { get; set; }
        public string KorisnickoIme { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }
}
