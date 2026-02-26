using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Primitives;
using OpenIddict.Validation.AspNetCore;
using OpenIddictServer.Data;
using OpenIddictServer.IdentityServer;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

// 1️⃣ DbContext
builder.Services.AddDbContext<ApplicationDbContext>(options =>
{
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection"));
    options.UseOpenIddict();
});

// 2️⃣ Identity
builder.Services.AddIdentity<ApplicationUser, IdentityRole>()
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders();

// 3️⃣ OpenIddict
builder.Services.AddOpenIddict()
    .AddCore(options =>
    {
        options.UseEntityFrameworkCore()
               .UseDbContext<ApplicationDbContext>();
    })
    .AddServer(options =>
    {
        options.SetTokenEndpointUris("/api/token/connect");

        // Flows
        options.AllowPasswordFlow()
               .AllowRefreshTokenFlow();

        // Lifetime
        options.SetAccessTokenLifetime(TimeSpan.FromMinutes(10));
        options.SetRefreshTokenLifetime(TimeSpan.FromDays(7));

        // Dev certificates (production: real certs)
        options.AddDevelopmentEncryptionCertificate()
               .AddDevelopmentSigningCertificate();

        // Passthrough to controller
        options.UseAspNetCore()
               .EnableTokenEndpointPassthrough();

        // For learning, allow anonymous client
        options.AcceptAnonymousClients();
    })
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.UseAspNetCore();
    });

// 4️⃣ Authentication
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
});

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();


app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/api/token/connect") &&
        context.Request.Method == "POST" &&
        context.Request.ContentType != null &&
        context.Request.ContentType.Contains("application/json"))
    {
        context.Request.EnableBuffering();

        string body;
        using (var reader = new StreamReader(
            context.Request.Body,
            encoding: Encoding.UTF8,
            detectEncodingFromByteOrderMarks: false,
            leaveOpen: true))
        {
            body = await reader.ReadToEndAsync();
            context.Request.Body.Position = 0;
        }

        if (!string.IsNullOrEmpty(body))
        {
            var jsonDoc = JsonDocument.Parse(body);
            var formFields = new Dictionary<string, StringValues>();

            foreach (var prop in jsonDoc.RootElement.EnumerateObject())
            {
                formFields[prop.Name] = new StringValues(prop.Value.GetString());
            }

            var formContent = string.Join("&", formFields.Select(kv =>
                $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value.ToString())}"));

            var formBytes = Encoding.UTF8.GetBytes(formContent);
            context.Request.Body = new MemoryStream(formBytes);
            context.Request.ContentType = "application/x-www-form-urlencoded";
            context.Request.ContentLength = formBytes.Length;  // ← important!
        }
    }

    await next();
});


app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.UseSwagger();
app.UseSwaggerUI();
app.Run();