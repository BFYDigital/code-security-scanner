namespace Demo.Core.Data;

public class Repo
{
    private readonly dynamic _db = null!;

    public void Run(string sql)
    {
        _db.Database.ExecuteSqlRaw(sql);
    }

    public string Build(string userName)
    {
        var query = "SELECT * FROM Users WHERE Name = '" + userName + "'";
        return query;
    }
}
