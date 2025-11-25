using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using RentACar.API.DTOs;
using RentACar.API.Models;
using RentACar.API.Services;
using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace RentACar.API.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class KorisnikController(AuthService authService, MongoDBService mongoDBService) : Controller
    {
        private readonly MongoDBService _mongoDBService = mongoDBService;
        private static Korisnik k = new();

        [HttpGet]
        public async Task<List<Korisnik>> VratiKorisnike()
        {
            return await _mongoDBService.GetKorisnik();
        }

        [HttpPost]
        public async Task<IActionResult> UpisiKorisnika(AdminDTO request)
        {
            var hPassword = new PasswordHasher<Korisnik>().HashPassword(k, request.Password);
            k.KorisnickoIme = request.KorisnickoIme;
            k.PasswordHash = hPassword;
            k.Ime = request.Ime;
            k.Prezime = request.Prezime;
            k.Email = request.Email;
            k.BrTelefona = request.BrTelefona;
            k.Role = request.Role;
            await _mongoDBService.PostKorisnik(k);
            return CreatedAtAction(nameof(VratiKorisnike), new { id = k.Id }, k);
        }

        [HttpPut("{id}")]
        public async Task<IActionResult> UpdateKorisnika(AdminDTO request, string id)
        {
            var hPassword = new PasswordHasher<Korisnik>().HashPassword(k, request.Password);
            await _mongoDBService.UpdateKorisnik(request, id, hPassword);
            return Ok();
        }

        [HttpDelete("{id}")]
        public async Task<IActionResult> ObrisiKorisnika(string id)
        {
            await _mongoDBService.DeleteKorisnik(id);
            return NoContent();
        }

        [HttpPost("register")]
        public async Task<ActionResult<Korisnik>> Register(KorisnikDTO request)
        {
            var k = await authService.RegisterAsync(request);
            if (k is null)
                return BadRequest("Username vec postoji");
            return Ok(k);
        }

        [HttpPost("login")]
        public async Task<ActionResult<TokenResponseDTO>> Login(LoginKorisnikDTO request)
        {
            // 1. Provera da li su polja prazna (Frontend to vec radi, ali backend mora takodje)
            if (string.IsNullOrEmpty(request.KorisnickoIme) || string.IsNullOrEmpty(request.Password))
            {
                return BadRequest("Nedostaje korisničko ime ili lozinka."); // Vraca 400
            }

            var response = await authService.LoginAsync(request);

            // 2. Ako servis vrati null, znaci da podaci nisu tacni
            if (response is null)
                return Unauthorized("Pogrešno korisničko ime ili lozinka."); // BITNO: Vraca 401

            return Ok(response);
        }

        [HttpPost("refresh-token")]
        public async Task<ActionResult<TokenResponseDTO>> RefreshToken(RefreshTokenRequestDTO request)
        {
            var result = await authService.RefreshTokensAsync(request);
            if (result is null || result.AccessToken is null || result.RefreshToken is null)
            {
                return Unauthorized("Invalid refresh token");
            }
            return Ok(result);
        }


        [Authorize]
        [HttpGet("authenticate")]
        public IActionResult Authentication()
        {
            return Ok("Autentifikovani ste");
        }

        [Authorize(Roles = "admin")]
        [HttpGet("admin")]
        public IActionResult AdminOnly()
        {
            return Ok("Autentifikovani ste kao admin");
        }
    }
}
