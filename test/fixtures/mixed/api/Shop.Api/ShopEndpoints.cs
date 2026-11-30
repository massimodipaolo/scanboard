using Microsoft.Data.SqlClient;

// deliberate problems, for the scanners to find: SQL built from input, a file path from input. In a class rather than
// in Program.cs's top-level statements: CodeQL doesn't follow minimal API parameters from there.
public static class ShopEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/user", (string name) =>
        {
            using var conn = new SqlConnection(app.Configuration.GetConnectionString("Shop"));
            conn.Open();
            using var cmd = new SqlCommand("SELECT Email FROM Users WHERE Name = '" + name + "'", conn);
            return cmd.ExecuteScalar()?.ToString();
        });

        app.MapGet("/invoice", (string name) => File.ReadAllText(Path.Combine("invoices", name)));
    }
}
