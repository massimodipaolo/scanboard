var app = WebApplication.CreateBuilder(args).Build();
ShopEndpoints.Map(app);
app.Run();

public partial class Program;
