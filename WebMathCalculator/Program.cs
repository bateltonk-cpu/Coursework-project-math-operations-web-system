using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("DefaultConnection")));

builder.Services.AddSingleton<PasswordHasherService>();
builder.Services.AddSingleton<OperationTokenService>();
builder.Services.AddSingleton<CalculatorService>();

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/";
        options.AccessDeniedPath = "/";
        options.Cookie.Name = "webmath.auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.ExpireTimeSpan = TimeSpan.FromHours(8);

        options.Events = new CookieAuthenticationEvents
        {
            OnRedirectToLogin = context =>
            {
                if (context.Request.Path.StartsWithSegments("/api"))
                {
                    context.Response.StatusCode = 401;
                    return Task.CompletedTask;
                }

                context.Response.Redirect(context.RedirectUri);
                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
    DbSeeder.Seed(db);
}

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

// ===================== AUTH =====================

app.MapPost("/api/register", async (RegisterDto dto, AppDbContext db, PasswordHasherService hasher) =>
{
    if (string.IsNullOrWhiteSpace(dto.Name) || string.IsNullOrWhiteSpace(dto.Password))
        return Results.BadRequest(new { error = "Укажите логин и пароль." });

    if (dto.Password.Length < 6)
        return Results.BadRequest(new { error = "Пароль должен содержать минимум 6 символов." });

    var name = dto.Name.Trim();

    if (await db.Users.AnyAsync(u => u.Name == name))
        return Results.BadRequest(new { error = "Пользователь с таким логином уже существует." });

    var user = new User
    {
        Name = name,
        PasswordHash = hasher.Hash(dto.Password),
        Role = "client"
    };

    db.Users.Add(user);
    await db.SaveChangesAsync();

    return Results.Ok(new { message = "Регистрация выполнена успешно." });
});

app.MapPost("/api/login", async (LoginDto dto, AppDbContext db, PasswordHasherService hasher, HttpContext ctx) =>
{
    var user = await db.Users.FirstOrDefaultAsync(u => u.Name == dto.Name.Trim());

    if (user is null || !hasher.Verify(dto.Password, user.PasswordHash))
        return Results.BadRequest(new { error = "Неверный логин или пароль." });

    var claims = new List<Claim>
    {
        new(ClaimTypes.Name, user.Name),
        new(ClaimTypes.Role, user.Role)
    };

    var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    var principal = new ClaimsPrincipal(identity);

    await ctx.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        principal,
        new AuthenticationProperties { IsPersistent = true });

    return Results.Ok(new { name = user.Name, role = user.Role });
});

app.MapPost("/api/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok(new { message = "Выход выполнен." });
})
.RequireAuthorization();

app.MapGet("/api/me", (HttpContext ctx) =>
{
    if (ctx.User.Identity?.IsAuthenticated != true)
        return Results.Unauthorized();

    return Results.Ok(new
    {
        name = ctx.User.Identity.Name,
        role = ctx.User.FindFirstValue(ClaimTypes.Role)
    });
})
.RequireAuthorization();

// ===================== CATEGORIES =====================

app.MapGet("/api/categories", async (AppDbContext db) =>
{
    return Results.Ok(await db.Categories
        .OrderBy(c => c.Name)
        .Select(c => new { id = c.Id, name = c.Name })
        .ToListAsync());
})
.RequireAuthorization();

app.MapPost("/api/categories", async (CategoryCreateDto dto, AppDbContext db) =>
{
    if (string.IsNullOrWhiteSpace(dto.Name))
        return Results.BadRequest(new { error = "Укажите название категории." });

    var name = dto.Name.Trim();

    if (await db.Categories.AnyAsync(c => c.Name == name))
        return Results.BadRequest(new { error = "Такая категория уже существует." });

    var category = new Category { Name = name };

    db.Categories.Add(category);
    await db.SaveChangesAsync();

    return Results.Ok(new { id = category.Id, name = category.Name });
})
.RequireAuthorization(policy => policy.RequireRole("organizer"));

app.MapDelete("/api/categories/{id:int}", async (int id, AppDbContext db) =>
{
    var category = await db.Categories.FindAsync(id);

    if (category is null)
        return Results.NotFound(new { error = "Категория не найдена." });

    db.Categories.Remove(category);
    await db.SaveChangesAsync();

    return Results.Ok(new { message = "Категория удалена." });
})
.RequireAuthorization(policy => policy.RequireRole("organizer"));

// ===================== OPERATIONS =====================

app.MapGet("/api/operations", async (int? categoryId, AppDbContext db, OperationTokenService tokenService) =>
{
    var query = db.Operations
        .Include(o => o.Category)
        .AsQueryable();

    if (categoryId.HasValue)
        query = query.Where(o => o.CategoryId == categoryId.Value);

    var items = await query
        .OrderBy(o => o.Category!.Name)
        .ThenBy(o => o.Name)
        .Select(o => new
        {
            Id = o.Id,
            CategoryId = o.CategoryId,
            CategoryName = o.Category!.Name,
            Name = o.Name,
            ImageUrl = o.ImageUrl
        })
        .ToListAsync();

    var result = items.Select(o => new
    {
        id = o.Id,
        categoryId = o.CategoryId,
        categoryName = o.CategoryName,
        name = o.Name,
        imageUrl = o.ImageUrl,
        insertToken = tokenService.GetInsertToken(o.Name)
    });

    return Results.Ok(result);
})
.RequireAuthorization();

app.MapPost("/api/operations", async (OperationCreateDto dto, AppDbContext db, OperationTokenService tokenService) =>
{
    if (string.IsNullOrWhiteSpace(dto.Name))
        return Results.BadRequest(new { error = "Укажите название операции." });

    var category = await db.Categories.FindAsync(dto.CategoryId);

    if (category is null)
        return Results.BadRequest(new { error = "Категория не найдена." });

    var name = dto.Name.Trim();

    if (await db.Operations.AnyAsync(o => o.CategoryId == dto.CategoryId && o.Name == name))
        return Results.BadRequest(new { error = "Такая операция уже существует в выбранной категории." });

    var operation = new Operation
    {
        CategoryId = dto.CategoryId,
        Name = name,
        ImageUrl = string.IsNullOrWhiteSpace(dto.ImageUrl) ? null : dto.ImageUrl.Trim()
    };

    db.Operations.Add(operation);
    await db.SaveChangesAsync();

    return Results.Ok(new
    {
        id = operation.Id,
        categoryId = operation.CategoryId,
        name = operation.Name,
        imageUrl = operation.ImageUrl,
        insertToken = tokenService.GetInsertToken(operation.Name)
    });
})
.RequireAuthorization(policy => policy.RequireRole("organizer"));

app.MapDelete("/api/operations/{id:int}", async (int id, AppDbContext db) =>
{
    var operation = await db.Operations.FindAsync(id);

    if (operation is null)
        return Results.NotFound(new { error = "Операция не найдена." });

    db.Operations.Remove(operation);
    await db.SaveChangesAsync();

    return Results.Ok(new { message = "Операция удалена." });
})
.RequireAuthorization(policy => policy.RequireRole("organizer"));

// ===================== CALCULATE =====================

app.MapPost("/api/calculate", async (CalculateDto dto, AppDbContext db, CalculatorService calculator, OperationTokenService tokenService) =>
{
    if (string.IsNullOrWhiteSpace(dto.Expression))
        return Results.BadRequest(new { error = "Введите выражение." });

    if (dto.Expression.Length > 1000)
        return Results.BadRequest(new { error = "Слишком длинное выражение." });

    var operations = await db.Operations.AsNoTracking().ToListAsync();
    var allowedTokens = tokenService.GetAllowedTokens(operations);

    try
    {
        var result = calculator.Evaluate(dto.Expression, allowedTokens, dto.UseDegrees);

        if (!double.IsFinite(result))
            return Results.BadRequest(new { error = "Результат не определён." });

        return Results.Ok(new
        {
            expression = dto.Expression,
            result
        });
    }
    catch (CalculatorException ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
    catch
    {
        return Results.BadRequest(new { error = "Не удалось вычислить выражение." });
    }
})
.RequireAuthorization();

app.Run();

// ===================== MODELS =====================

public class User
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = "client";
}

public class Category
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public List<Operation> Operations { get; set; } = new();
}

public class Operation
{
    public int Id { get; set; }
    public int CategoryId { get; set; }
    public string Name { get; set; } = string.Empty;
    public string? ImageUrl { get; set; }
    public Category? Category { get; set; }
}

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<User> Users => Set<User>();
    public DbSet<Category> Categories => Set<Category>();
    public DbSet<Operation> Operations => Set<Operation>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>()
            .HasIndex(u => u.Name)
            .IsUnique();

        modelBuilder.Entity<Operation>()
            .HasOne(o => o.Category)
            .WithMany(c => c.Operations)
            .HasForeignKey(o => o.CategoryId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}

// ===================== DTO =====================

public record RegisterDto(string Name, string Password);
public record LoginDto(string Name, string Password);
public record CategoryCreateDto(string Name);
public record OperationCreateDto(int CategoryId, string Name, string? ImageUrl);
public record CalculateDto(string Expression, bool UseDegrees = false);

// ===================== PASSWORD HASH =====================

public class PasswordHasherService
{
    private const int Iterations = 100_000;

    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            32);

        return $"{Convert.ToBase64String(salt)}.{Convert.ToBase64String(hash)}";
    }

    public bool Verify(string password, string storedHash)
    {
        try
        {
            var parts = storedHash.Split('.', 2);

            if (parts.Length != 2)
                return false;

            var salt = Convert.FromBase64String(parts[0]);
            var expectedHash = Convert.FromBase64String(parts[1]);

            var actualHash = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                Iterations,
                HashAlgorithmName.SHA256,
                expectedHash.Length);

            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        catch
        {
            return false;
        }
    }
}

// ===================== OPERATION TOKENS =====================

public class OperationTokenService
{
    private static readonly string[] KnownTokens =
    {
        "+", "-", "*", "/", "^", "%",
        "sin", "cos", "tan", "asin", "acos", "atan",
        "sinh", "cosh", "tanh",
        "sqrt", "abs", "exp",
        "ln", "log", "log10", "log2",
        "clear", "backspace", "reset"
    };

    private static readonly Dictionary<string, string[]> NameAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["сложение"] = ["+"],
        ["вычитание"] = ["-"],
        ["умножение"] = ["*"],
        ["деление"] = ["/"],
        ["возведение в степень"] = ["^"],
        ["степень"] = ["^"],
        ["остаток от деления"] = ["%"],
        ["остаток"] = ["%"],

        ["синус"] = ["sin"],
        ["косинус"] = ["cos"],
        ["тангенс"] = ["tan"],
        ["tg"] = ["tan"],
        ["арксинус"] = ["asin"],
        ["арккосинус"] = ["acos"],
        ["арктангенс"] = ["atan"],

        ["гиперболический синус"] = ["sinh"],
        ["гиперболический косинус"] = ["cosh"],
        ["гиперболический тангенс"] = ["tanh"],

        ["квадратный корень"] = ["sqrt"],
        ["корень"] = ["sqrt"],
        ["модуль"] = ["abs"],
        ["экспонента"] = ["exp"],

        ["натуральный логарифм"] = ["ln"],
        ["десятичный логарифм"] = ["log10"],
        ["двоичный логарифм"] = ["log2"],
        ["логарифм"] = ["log"],

        ["очистить"] = ["clear"],
        ["удалить"] = ["backspace"],
        ["сброс"] = ["reset"]
    };

    public static string Normalize(string? value)
    {
        return (value ?? string.Empty).Trim().ToLowerInvariant().Replace('ё', 'е');
    }

    public static string CanonicalToken(string token)
    {
        var normalized = Normalize(token);

        return normalized switch
        {
            "tg" => "tan",
            "arcsin" => "asin",
            "arccos" => "acos",
            "arctan" => "atan",
            _ => normalized
        };
    }

    public static string ResolveIdent(string? ident)
    {
        var normalized = Normalize(ident);

        return normalized switch
        {
            "пи" => "pi",
            "е" => "e",
            "синус" => "sin",
            "косинус" => "cos",
            "тангенс" => "tan",
            "арксинус" => "asin",
            "арккосинус" => "acos",
            "арктангенс" => "atan",
            "корень" => "sqrt",
            "квадратный корень" => "sqrt",
            "модуль" => "abs",
            "экспонента" => "exp",
            "натуральный логарифм" => "ln",
            "десятичный логарифм" => "log10",
            "двоичный логарифм" => "log2",
            "логарифм" => "log",
            _ => CanonicalToken(normalized)
        };
    }

    public HashSet<string> GetAllowedTokens(IEnumerable<Operation> operations)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var operation in operations)
        {
            foreach (var token in GetTokensForName(operation.Name))
            {
                result.Add(token);
            }
        }

        return result;
    }

    public string GetInsertToken(string? name)
    {
        var tokens = GetTokensForName(name);

        if (tokens.Count > 0)
            return tokens[0];

        return string.IsNullOrWhiteSpace(name) ? string.Empty : name.Trim();
    }

    public IReadOnlyList<string> GetTokensForName(string? name)
    {
        var result = new List<string>();
        var normalized = Normalize(name);

        if (string.IsNullOrWhiteSpace(normalized))
            return result;

        void AddToken(string token)
        {
            var canonical = CanonicalToken(token);

            if (!result.Contains(canonical, StringComparer.OrdinalIgnoreCase))
                result.Add(canonical);
        }

        var direct = CanonicalToken(normalized);

        if (KnownTokens.Contains(direct))
        {
            AddToken(direct);
            return result;
        }

        if (NameAliases.TryGetValue(normalized, out var aliasTokens))
        {
            foreach (var token in aliasTokens)
                AddToken(token);

            return result;
        }

        foreach (var token in KnownTokens.OrderByDescending(t => t.Length))
        {
            if (IsSymbolToken(token))
            {
                if (normalized.Contains(token, StringComparison.OrdinalIgnoreCase))
                    AddToken(token);
            }
            else
            {
                if (Regex.IsMatch(normalized, $@"\b{Regex.Escape(token)}\b", RegexOptions.IgnoreCase))
                    AddToken(token);
            }
        }

        foreach (var alias in NameAliases)
        {
            if (normalized.Contains(alias.Key, StringComparison.OrdinalIgnoreCase))
            {
                foreach (var token in alias.Value)
                    AddToken(token);
            }
        }

        return result;
    }

    private static bool IsSymbolToken(string token)
    {
        return token.Length == 1 && !char.IsLetter(token[0]);
    }
}

// ===================== CALCULATOR =====================

public class CalculatorException : Exception
{
    public CalculatorException(string message) : base(message)
    {
    }
}

public class CalculatorService
{
    public double Evaluate(string expression, HashSet<string> allowedTokens, bool useDegrees = false)
    {
        expression = (expression ?? string.Empty).Trim();

        if (string.IsNullOrWhiteSpace(expression))
            throw new CalculatorException("Введите выражение.");

        var tokens = Tokenizer.Tokenize(expression);
        var parser = new Parser(tokens, allowedTokens, useDegrees);

        return parser.Parse();
    }

    private enum TokenType
    {
        Number,
        Identifier,
        Operator,
        LeftParen,
        RightParen,
        Separator,
        End
    }

    private class Token
    {
        public TokenType Type { get; set; }
        public string Text { get; set; } = string.Empty;
        public double Value { get; set; }
    }

    private static class Tokenizer
    {
        public static List<Token> Tokenize(string input)
        {
            input = input.Replace(',', '.');

            var tokens = new List<Token>();
            var i = 0;

            while (i < input.Length)
            {
                var c = input[i];

                if (char.IsWhiteSpace(c))
                {
                    i++;
                    continue;
                }

                if (char.IsDigit(c) || c == '.')
                {
                    var match = Regex.Match(
                        input[i..],
                        @"^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?");

                    if (!match.Success)
                        throw new CalculatorException("Некорректное число.");

                    var text = match.Value;

                    if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var value))
                        throw new CalculatorException("Некорректное число.");

                    tokens.Add(new Token
                    {
                        Type = TokenType.Number,
                        Text = text,
                        Value = value
                    });

                    i += text.Length;
                    continue;
                }

                if (char.IsLetter(c) || c == '_')
                {
                    var match = Regex.Match(
                        input[i..],
                        @"^[A-Za-zА-Яа-яЁё_][A-Za-zА-Яа-яЁё_0-9]*");

                    var text = match.Value;

                    tokens.Add(new Token
                    {
                        Type = TokenType.Identifier,
                        Text = text
                    });

                    i += text.Length;
                    continue;
                }

                switch (c)
                {
                    case '(':
                        tokens.Add(new Token { Type = TokenType.LeftParen, Text = "(" });
                        i++;
                        continue;

                    case ')':
                        tokens.Add(new Token { Type = TokenType.RightParen, Text = ")" });
                        i++;
                        continue;

                    case ';':
                        tokens.Add(new Token { Type = TokenType.Separator, Text = ";" });
                        i++;
                        continue;

                    case '+':
                    case '-':
                    case '/':
                    case '%':
                    case '^':
                        tokens.Add(new Token { Type = TokenType.Operator, Text = c.ToString() });
                        i++;
                        continue;

                    case '*':
                        if (i + 1 < input.Length && input[i + 1] == '*')
                        {
                            tokens.Add(new Token { Type = TokenType.Operator, Text = "^" });
                            i += 2;
                        }
                        else
                        {
                            tokens.Add(new Token { Type = TokenType.Operator, Text = "*" });
                            i++;
                        }
                        continue;

                    case '×':
                        tokens.Add(new Token { Type = TokenType.Operator, Text = "*" });
                        i++;
                        continue;

                    case '÷':
                        tokens.Add(new Token { Type = TokenType.Operator, Text = "/" });
                        i++;
                        continue;

                    case '−':
                        tokens.Add(new Token { Type = TokenType.Operator, Text = "-" });
                        i++;
                        continue;

                    default:
                        throw new CalculatorException($"Недопустимый символ: {c}");
                }
            }

            tokens.Add(new Token { Type = TokenType.End });
            return tokens;
        }
    }

    private class Parser
    {
        private readonly List<Token> _tokens;
        private readonly HashSet<string> _allowedTokens;
        private readonly bool _useDegrees;
        private int _position;

        public Parser(List<Token> tokens, HashSet<string> allowedTokens, bool useDegrees)
        {
            _tokens = tokens;
            _allowedTokens = allowedTokens;
            _useDegrees = useDegrees;
        }

        private Token Current => _position < _tokens.Count ? _tokens[_position] : _tokens[^1];

        public double Parse()
        {
            var result = ParseExpression(0);

            if (Current.Type != TokenType.End)
                throw new CalculatorException("Неожиданный символ после выражения.");

            return result;
        }

        private double ParseExpression(int minPrecedence)
        {
            var left = ParsePrefix();

            while (true)
            {
                if (Current.Type != TokenType.Operator)
                    break;

                var op = Current.Text;
                var precedence = GetBinaryPrecedence(op);

                if (precedence == 0 || precedence < minPrecedence)
                    break;

                RequireOperationAllowed(op);
                _position++;

                var rightPrecedence = op == "^" ? precedence : precedence + 1;
                var right = ParseExpression(rightPrecedence);

                left = ApplyBinary(op, left, right);
            }

            return left;
        }

        private double ParsePrefix()
        {
            if (Current.Type == TokenType.Operator && (Current.Text == "-" || Current.Text == "+"))
            {
                var op = Current.Text;
                RequireOperationAllowed(op);
                _position++;

                var value = ParseExpression(3);
                return op == "-" ? -value : value;
            }

            return ParsePrimary();
        }

        private double ParsePrimary()
        {
            var token = Current;

            if (token.Type == TokenType.Number)
            {
                _position++;
                return token.Value;
            }

            if (token.Type == TokenType.LeftParen)
            {
                _position++;
                var value = ParseExpression(0);

                if (Current.Type != TokenType.RightParen)
                    throw new CalculatorException("Ожидалась закрывающая скобка.");

                _position++;
                return value;
            }

            if (token.Type == TokenType.Identifier)
            {
                _position++;

                var ident = OperationTokenService.ResolveIdent(token.Text);

                if (ident == "pi")
                    return Math.PI;

                if (ident == "e")
                    return Math.E;

                if (Current.Type == TokenType.LeftParen)
                {
                    RequireOperationAllowed(ident);
                    _position++;

                    var args = new List<double>();

                    if (Current.Type != TokenType.RightParen)
                    {
                        args.Add(ParseExpression(0));

                        while (Current.Type == TokenType.Separator)
                        {
                            _position++;
                            args.Add(ParseExpression(0));
                        }
                    }

                    if (Current.Type != TokenType.RightParen)
                        throw new CalculatorException("Ожидалась закрывающая скобка.");

                    _position++;
                    return ApplyFunction(ident, args);
                }

                throw new CalculatorException($"Операция '{token.Text}' должна использоваться со скобками, например {ident}(...).");
            }

            throw new CalculatorException("Некорректное выражение.");
        }

        private void RequireOperationAllowed(string token)
        {
            if (!_allowedTokens.Contains(token))
                throw new CalculatorException($"Операция '{token}' недоступна. Обратитесь к администратору.");
        }

        private static int GetBinaryPrecedence(string op)
        {
            return op switch
            {
                "+" or "-" => 1,
                "*" or "/" or "%" => 2,
                "^" => 3,
                _ => 0
            };
        }

        private double ApplyBinary(string op, double left, double right)
        {
            switch (op)
            {
                case "+":
                    return left + right;

                case "-":
                    return left - right;

                case "*":
                    return left * right;

                case "/":
                    if (right == 0)
                        throw new CalculatorException("Деление на ноль запрещено.");

                    return left / right;

                case "%":
                    if (right == 0)
                        throw new CalculatorException("Остаток от деления на ноль не определён.");

                    return left % right;

                case "^":
                    return Math.Pow(left, right);

                default:
                    throw new CalculatorException($"Неизвестная операция: {op}");
            }
        }

        private double ToRadians(double value)
        {
            return _useDegrees ? value * Math.PI / 180d : value;
        }

        private double FromRadians(double value)
        {
            return _useDegrees ? value * 180d / Math.PI : value;
        }

        private static void RequireArgs(string name, List<double> args, int count)
        {
            if (args.Count != count)
                throw new CalculatorException($"Функция {name} принимает {count} аргумент(ов).");
        }

        private double ApplyFunction(string name, List<double> args)
        {
            switch (name)
            {
                case "sin":
                    RequireArgs(name, args, 1);
                    return Math.Sin(ToRadians(args[0]));

                case "cos":
                    RequireArgs(name, args, 1);
                    return Math.Cos(ToRadians(args[0]));

                case "tan":
                    RequireArgs(name, args, 1);
                    return Math.Tan(ToRadians(args[0]));

                case "asin":
                    RequireArgs(name, args, 1);

                    if (args[0] < -1 || args[0] > 1)
                        throw new CalculatorException("Аргумент арксинуса должен быть в диапазоне [-1; 1].");

                    return FromRadians(Math.Asin(args[0]));

                case "acos":
                    RequireArgs(name, args, 1);

                    if (args[0] < -1 || args[0] > 1)
                        throw new CalculatorException("Аргумент арккосинуса должен быть в диапазоне [-1; 1].");

                    return FromRadians(Math.Acos(args[0]));

                case "atan":
                    RequireArgs(name, args, 1);
                    return FromRadians(Math.Atan(args[0]));

                case "sinh":
                    RequireArgs(name, args, 1);
                    return Math.Sinh(args[0]);

                case "cosh":
                    RequireArgs(name, args, 1);
                    return Math.Cosh(args[0]);

                case "tanh":
                    RequireArgs(name, args, 1);
                    return Math.Tanh(args[0]);

                case "sqrt":
                    RequireArgs(name, args, 1);

                    if (args[0] < 0)
                        throw new CalculatorException("Квадратный корень из отрицательного числа не определён.");

                    return Math.Sqrt(args[0]);

                case "abs":
                    RequireArgs(name, args, 1);
                    return Math.Abs(args[0]);

                case "exp":
                    RequireArgs(name, args, 1);
                    return Math.Exp(args[0]);

                case "ln":
                    RequireArgs(name, args, 1);

                    if (args[0] <= 0)
                        throw new CalculatorException("Натуральный логарифм определён только для положительных чисел.");

                    return Math.Log(args[0]);

                case "log10":
                    RequireArgs(name, args, 1);

                    if (args[0] <= 0)
                        throw new CalculatorException("Десятичный логарифм определён только для положительных чисел.");

                    return Math.Log10(args[0]);

                case "log2":
                    RequireArgs(name, args, 1);

                    if (args[0] <= 0)
                        throw new CalculatorException("Двоичный логарифм определён только для положительных чисел.");

                    return Math.Log2(args[0]);

                case "log":
                    if (args.Count == 1)
                    {
                        if (args[0] <= 0)
                            throw new CalculatorException("Логарифм определён только для положительных чисел.");

                        return Math.Log(args[0]);
                    }

                    if (args.Count == 2)
                    {
                        var basis = args[0];
                        var x = args[1];

                        if (basis <= 0 || basis == 1)
                            throw new CalculatorException("Основание логарифма должно быть положительным и не равным 1.");

                        if (x <= 0)
                            throw new CalculatorException("Аргумент логарифма должен быть положительным.");

                        return Math.Log(x, basis);
                    }

                    throw new CalculatorException("Функция log принимает 1 аргумент или 2 аргумента: log(основание; число).");

                default:
                    throw new CalculatorException($"Функция '{name}' не поддерживается.");
            }
        }
    }
}

// ===================== SEED =====================

public static class DbSeeder
{
    public static void Seed(AppDbContext db)
    {
        var hasher = new PasswordHasherService();

        if (!db.Users.Any())
        {
            db.Users.AddRange(
                new User
                {
                    Name = "admin",
                    PasswordHash = hasher.Hash("Admin123!"),
                    Role = "organizer"
                },
                new User
                {
                    Name = "client",
                    PasswordHash = hasher.Hash("Client123!"),
                    Role = "client"
                });

            db.SaveChanges();
        }

        if (!db.Categories.Any())
        {
            var arithmetic = new Category { Name = "Арифметические операции" };
            var trig = new Category { Name = "Тригонометрические операции" };
            var log = new Category { Name = "Логарифмические операции" };
            var storage = new Category { Name = "Хранение результатов" };

            db.Categories.AddRange(arithmetic, trig, log, storage);
            db.SaveChanges();

            db.Operations.AddRange(
                new Operation { CategoryId = arithmetic.Id, Name = "+" },
                new Operation { CategoryId = arithmetic.Id, Name = "-" },
                new Operation { CategoryId = arithmetic.Id, Name = "*" },
                new Operation { CategoryId = arithmetic.Id, Name = "/" },
                new Operation { CategoryId = arithmetic.Id, Name = "^" },
                new Operation { CategoryId = arithmetic.Id, Name = "%" },
                new Operation { CategoryId = arithmetic.Id, Name = "sqrt" },
                new Operation { CategoryId = arithmetic.Id, Name = "abs" },

                new Operation { CategoryId = trig.Id, Name = "sin" },
                new Operation { CategoryId = trig.Id, Name = "cos" },
                new Operation { CategoryId = trig.Id, Name = "tan" },
                new Operation { CategoryId = trig.Id, Name = "asin" },
                new Operation { CategoryId = trig.Id, Name = "acos" },
                new Operation { CategoryId = trig.Id, Name = "atan" },

                new Operation { CategoryId = log.Id, Name = "ln" },
                new Operation { CategoryId = log.Id, Name = "log" },
                new Operation { CategoryId = log.Id, Name = "log10" },
                new Operation { CategoryId = log.Id, Name = "log2" },
                new Operation { CategoryId = log.Id, Name = "exp" },

                new Operation { CategoryId = storage.Id, Name = "Очистить" },
                new Operation { CategoryId = storage.Id, Name = "Удалить последний символ" },
                new Operation { CategoryId = storage.Id, Name = "Сбросить вычисление" });

            db.SaveChanges();
        }
    }
}