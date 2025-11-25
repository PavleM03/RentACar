using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using MongoDB.Bson;
using Microsoft.IdentityModel.Tokens;
using RentACar.API.Data;
using RentACar.API.DTOs;
using RentACar.API.Models;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;


namespace RentACar.API.Services
{
    public class AuthService(KorisnikDbContext context, IConfiguration configuration)
    {
        public async Task<Korisnik?> RegisterAsync(KorisnikDTO request)
        {
            if (await context.Korisnici.AnyAsync(k => k.KorisnickoIme == request.KorisnickoIme))
            {
                return null;
            }
            var k = new Korisnik();

            // --- DODAJ OVU LINIJU ---
            // Ako je tvoj Id tipa string:
            k.Id = ObjectId.GenerateNewId().ToString();

            var hPassword = new PasswordHasher<Korisnik>().HashPassword(k, request.Password);
            k.KorisnickoIme = request.KorisnickoIme;
            k.PasswordHash = hPassword;
            k.Ime = request.Ime;
            k.Prezime = request.Prezime;
            k.Email = request.Email;
            k.BrTelefona = request.BrTelefona;
            k.Role = "klijent";
            context.Korisnici.Add(k);
            await context.SaveChangesAsync();
            return k;
        }

        public async Task<TokenResponseDTO?> LoginAsync(LoginKorisnikDTO request)
        {
            var nk = await context.Korisnici.FirstOrDefaultAsync(k => k.KorisnickoIme == request.KorisnickoIme);
            if (nk is null)
            {
                return null;
            }

            if (new PasswordHasher<Korisnik>().VerifyHashedPassword(nk, nk.PasswordHash, request.Password) == PasswordVerificationResult.Failed)
            {
                return null;
            }

            return await CreateTokenResponse(nk);
        }

        private async Task<TokenResponseDTO> CreateTokenResponse(Korisnik nk)
        {
            return new TokenResponseDTO
            {
                AccessToken = CreateToken(nk),
                RefreshToken = await GenerateAndSaveRefreshToken(nk)
            };
        }

        private string CreateToken(Korisnik korisnik)
        {
            var claims = new List<Claim> {
                new Claim(ClaimTypes.Name,korisnik.KorisnickoIme),
                new Claim(ClaimTypes.NameIdentifier,korisnik.Id!.ToString()),
                new Claim(ClaimTypes.Role,korisnik.Role),
            };
            var key = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(configuration.GetValue<string>("AppSettings:Token")!));

            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha512);

            var tokenDescriptor = new JwtSecurityToken(
                issuer: configuration.GetValue<string>("AppSettings:Issuer"),
                audience: configuration.GetValue<string>("AppSettings:Audience"),
                claims: claims,
                expires: DateTime.UtcNow.AddDays(1),
                signingCredentials: creds);

            return new JwtSecurityTokenHandler().WriteToken(tokenDescriptor);
        }

        private static string GenerateRefreshToken()
        {
            var rand = new byte[32];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(rand);
            return Convert.ToBase64String(rand);
        }

        private async Task<string> GenerateAndSaveRefreshToken(Korisnik korisnik)
        {
            var refreshToken = GenerateRefreshToken();
            korisnik.RefreshToken = refreshToken;
            korisnik.RefreshTokenExpiryTime = DateTime.UtcNow.AddDays(7);
            await context.SaveChangesAsync();
            return refreshToken;
        }

        private async Task<Korisnik?> ValidateRefreshTokenAsync(string korisnikId, string refreshToken)
        {
            var k = await context.Korisnici.FindAsync(korisnikId);
            if (k is null || k.RefreshToken != refreshToken || k.RefreshTokenExpiryTime <= DateTime.UtcNow)
            {
                return null;
            }
            return k;
        }

        public async Task<TokenResponseDTO?> RefreshTokensAsync(RefreshTokenRequestDTO request)
        {
            var k = await ValidateRefreshTokenAsync(request.UserId, request.RefreshToken);
            if (k is null)
                return null;
            return await CreateTokenResponse(k);
        }
    }
}
