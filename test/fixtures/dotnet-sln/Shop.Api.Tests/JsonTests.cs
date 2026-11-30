using System.Text.Json;

public class JsonTests
{
    [Fact]
    public void ReadsAUser() => Assert.Equal("ada", JsonSerializer.Deserialize<Dictionary<string, string>>("{\"name\":\"ada\"}")!["name"]);
}
