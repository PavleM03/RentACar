using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using MongoDB.EntityFrameworkCore;
using MongoDB.Driver;
using RentACar.API.Data;
using RentACar.API.Models;
using RentACar.API.Services;
using System.Text;

var builder = WebApplication.CreateBuilder(args);
// --- 1. DODAJ OVAJ DEO (AddCors) ---
builder.Services.AddCors(options =>
{
    options.AddPolicy("ReactPolicy",
        builder =>
        {
            builder.WithOrigins("http://localhost:3000") // Tvoj React URL
                   .AllowAnyMethod()
                   .AllowAnyHeader()
                   .AllowCredentials(); // BITNO: Ovo mora jer u React-u imas 'withCredentials: true'
        });
});

builder.Services.Configure<MongoDBSettings>(builder.Configuration.GetSection("RentACarDatabaseSettings"));
builder.Services.AddSingleton<MongoDBService>();
builder.Services.AddDbContext<KorisnikDbContext>(options =>
    options.UseMongoDB(builder.Configuration["RentACarDatabaseSettings:ConnectionURI"]!, builder.Configuration["RentACarDatabaseSettings:DatabaseName"]!));
builder.Services.AddScoped<AuthService>();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidIssuer = builder.Configuration["AppSettings:Issuer"],
        ValidateAudience = true,
        ValidAudience = builder.Configuration["AppSettings:Audience"],
        IssuerSigningKey = new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(builder.Configuration["AppSettings:Token"]!)),
        ValidateIssuerSigningKey = true,
    };
});

builder.Services.AddControllers();

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.AddSecurityDefinition("bearer", new OpenApiSecurityScheme
    {
        Description = "Unesite JWT token",
        Type = SecuritySchemeType.Http,
        BearerFormat = "JWT",
        Scheme = "bearer"
    });
    options.AddSecurityRequirement(document => new OpenApiSecurityRequirement
    {
        [new OpenApiSecuritySchemeReference("bearer", document)] = []
    });
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseCors("ReactPolicy");

app.UseHttpsRedirection();

app.UseAuthorization();

app.MapControllers();

app.Run();