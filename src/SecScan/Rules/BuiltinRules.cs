namespace SecScan.Rules;

/// <summary>Yerleşik analizörlerin kural kimlikleri; analizörler kimliği yalnız bu sabitlerle yazar. Metinler rules/csharp/builtin.yaml içindedir.</summary>
public static class BuiltinRules
{
    public const string AuthUnprotected = "CS-AUTH-001";
    public const string AuthPermissionMissing = "CS-AUTH-002";
    public const string AuthAnonymousWrite = "CS-AUTH-003";
    public const string AuthSecretInQuery = "CS-AUTH-QS-001";
    public const string SqlConcat = "CS-SQLI-001";
    public const string SqlRaw = "CS-SQLI-004";
    public const string UploadUnrestricted = "CS-UPLOAD-001";
    public const string UploadContentTypeOnly = "CS-UPLOAD-002";
    public const string UploadNoContentCheck = "CS-UPLOAD-003";
    public const string ErrDeveloperPage = "CS-ERR-002";
    public const string SwaggerOpen = "CS-SWAGGER-001";
    public const string StaticFolder = "CS-STATIC-001";
    public const string BuildOutputTracked = "CFG-BUILD-001";
    public const string ScaVuln = "SCA-VULN";
    public const string ScaEolFramework = "SCA-EOL-FRAMEWORK";
    public const string ScaEolPackage = "SCA-EOL-PACKAGE";
    public const string ScaEolImage = "SCA-EOL-IMAGE";

    public static IReadOnlyList<string> All { get; } = new[]
    {
        AuthUnprotected, AuthPermissionMissing, AuthAnonymousWrite, AuthSecretInQuery,
        SqlConcat, SqlRaw,
        UploadUnrestricted, UploadContentTypeOnly, UploadNoContentCheck,
        ErrDeveloperPage, SwaggerOpen, StaticFolder,
        BuildOutputTracked,
        ScaVuln, ScaEolFramework, ScaEolPackage, ScaEolImage
    };
}
