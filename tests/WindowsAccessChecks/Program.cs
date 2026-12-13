using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Data.Sqlite;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows ACL regression check.");
var fixture = Path.Combine(Path.GetTempPath(), "pnt-access-check-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(fixture);
var database = Path.Combine(fixture, "pnt.db");
var certificate = Path.Combine(fixture, "node.pfx");
File.WriteAllBytes(certificate, [1, 2, 3, 4]);
var nested = Directory.CreateDirectory(Path.Combine(fixture, "nested"));
var protectedFile = Path.Combine(nested.FullName, "protected-state");
File.WriteAllText(protectedFile, "preserve me");
var connectionString = new SqliteConnectionStringBuilder { DataSource = database, Pooling = false }.ToString();
using var db = new SqliteConnection(connectionString);
db.Open();
using (var command = db.CreateCommand())
{
    command.CommandText = "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE state(value TEXT); INSERT INTO state VALUES('original identity');";
    command.ExecuteNonQuery();
}
// Keep SQLite open so the repair must preserve real WAL and SHM files as well.
static byte[] ReadShared(string path)
{
    using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    using var output = new MemoryStream(); input.CopyTo(output); return output.ToArray();
}
var wal = ReadShared(database + "-wal");
var shm = ReadShared(database + "-shm");
var identity = WindowsIdentity.GetCurrent().User!;
var group = new SecurityIdentifier("S-1-5-21-111111111-222222222-333333333-1234");
var acl = new FileSecurity();
acl.SetAccessRuleProtection(true, false);
acl.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl, AccessControlType.Allow));
new FileInfo(protectedFile).SetAccessControl(acl);
var storage = Directory.CreateDirectory(Path.Combine(fixture, "storage"));
var storageAcl = new DirectorySecurity();
storageAcl.SetAccessRuleProtection(true, false);
storageAcl.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl,
    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
storage.SetAccessControl(storageAcl);
var authority = Path.Combine(storage.FullName, "authority.key");
File.WriteAllBytes(authority, [8, 9, 10]);
var authorityAcl = new FileSecurity();
authorityAcl.SetAccessRuleProtection(true, false);
authorityAcl.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl, AccessControlType.Allow));
new FileInfo(authority).SetAccessControl(authorityAcl);
var authorityDescriptor = new FileInfo(authority).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
var diagnostics = Directory.CreateDirectory(Path.Combine(fixture, "diagnostics"));
var diagnosticsAcl = new DirectorySecurity();
diagnosticsAcl.SetSecurityDescriptorBinaryForm(storageAcl.GetSecurityDescriptorBinaryForm(), AccessControlSections.Access);
diagnostics.SetAccessControl(diagnosticsAcl);
var startupLog = new FileInfo(Path.Combine(diagnostics.FullName, "startup.log"));
File.WriteAllText(startupLog.FullName, "local startup failure");
var startupAcl = new FileSecurity();
startupAcl.SetSecurityDescriptorBinaryForm(authorityDescriptor, AccessControlSections.Access);
startupLog.SetAccessControl(startupAcl);
var diagnosticsDescriptor = diagnostics.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
var startupDescriptor = startupLog.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
File.SetAttributes(database, FileAttributes.ReadOnly);
var helper = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../scripts/deploy/access.ps1"));
// Delete an enumerated SQLite temporary file immediately before SetAccessControl.
var disappearing=Path.Combine(fixture,"PNT.DB-SHM.tmp");File.WriteAllText(disappearing,"temporary");
var helperSource=File.ReadAllText(helper);
if(!helperSource.Contains("try {Write-PntAcl}"))throw new Exception("ACL race injection point missing");
var instrumented=Path.Combine(Path.GetTempPath(),"pnt-acl-race-"+Guid.NewGuid().ToString("N")+".ps1");
File.WriteAllText(instrumented,helperSource.Replace("try {Write-PntAcl}","try {if([IO.Path]::GetFileName($Path) -eq 'PNT.DB-SHM.tmp'){[IO.File]::Delete($Path)};Write-PntAcl}"));
var script = ". '" + instrumented.Replace("'", "''") + "'; Set-PntDirectoryAcl -DataPath '" + fixture.Replace("'", "''") + "' -GroupSid '" + group.Value + "' -AdministratorSid '" + identity.Value + "'";
using var process = Process.Start(new ProcessStartInfo("powershell.exe")
{
    UseShellExecute = false,
    ArgumentList = { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "$ErrorActionPreference='Stop';" + script }
})!;
process.WaitForExit();
if (process.ExitCode != 0) throw new Exception("ACL repair failed; fixture: " + fixture);
File.Delete(instrumented);
if(File.Exists(disappearing))throw new Exception("Disappearing-file race was not exercised");
// A persistent I/O failure must still abort repair, rather than being swallowed.
File.WriteAllText(instrumented,helperSource.Replace("try {Write-PntAcl}","try {throw [IO.IOException]::new('persistent-acl-failure');Write-PntAcl}"));
var failureScript=". '"+instrumented.Replace("'","''")+"'; try {Set-PntDirectoryAcl -DataPath '"+fixture.Replace("'","''")+"' -GroupSid '"+group.Value+"' -AdministratorSid '"+identity.Value+"'}catch{if($_.Exception.GetBaseException().Message -eq 'persistent-acl-failure'){exit 0};exit 2};exit 3";
using(var failure=Process.Start(new ProcessStartInfo("powershell.exe"){UseShellExecute=false,ArgumentList={"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command","$ErrorActionPreference='Stop';"+failureScript}})!){failure.WaitForExit();if(failure.ExitCode!=0)throw new Exception("Persistent ACL error was suppressed");}
File.Delete(instrumented);
string[] privateDirectories = [storage.FullName, diagnostics.FullName];
foreach (var path in Directory.EnumerateFileSystemEntries(fixture, "*", SearchOption.AllDirectories).Prepend(fixture))
{
    if (privateDirectories.Any(privatePath => path == privatePath ||
        path.StartsWith(privatePath + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))) continue;
    var isDirectory = Directory.Exists(path);
    FileSystemSecurity security = isDirectory ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
    var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
    if (!security.AreAccessRulesProtected || rules.Any(r => r.AccessControlType != AccessControlType.Allow || r.IsInherited)) throw new Exception("Unprotected ACL: " + path);
    var required = new List<(string Sid, FileSystemRights Rights, InheritanceFlags Inherit)>
    {
        (identity.Value, FileSystemRights.FullControl, isDirectory ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None),
        ("S-1-5-18", FileSystemRights.FullControl, isDirectory ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None)
    };
    if (path == fixture)
        required.Add((group.Value, FileSystemRights.ReadAndExecute | FileSystemRights.Write, InheritanceFlags.None));
    else if (!path.StartsWith(database, StringComparison.OrdinalIgnoreCase))
        required.Add((group.Value, FileSystemRights.Modify, isDirectory ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None));
    foreach (var (sid, rights, inherit) in required)
    {
        var rule = rules.Single(r => r.IdentityReference.Value == sid);
        if ((rule.FileSystemRights & rights) != rights || rule.PropagationFlags != PropagationFlags.None ||
            rule.InheritanceFlags != inherit) throw new Exception("Wrong ACL: " + path);
    }
    if (rules.Length != required.Count) throw new Exception("Unexpected access: " + path);
}
if (!storage.GetAccessControl(AccessControlSections.Access).AreAccessRulesProtected ||
    !authorityDescriptor.SequenceEqual(new FileInfo(authority).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm()) ||
    !File.ReadAllBytes(authority).SequenceEqual(new byte[] { 8, 9, 10 }))
    throw new Exception("PNT access repair changed the private Storage authority.");
if (!diagnosticsDescriptor.SequenceEqual(diagnostics.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm()) ||
    !startupDescriptor.SequenceEqual(startupLog.GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm()) ||
    File.ReadAllText(startupLog.FullName) != "local startup failure")
    throw new Exception("PNT access repair changed private startup diagnostics.");
var nextSidecar = Path.Combine(fixture, "pnt.db-journal");
File.WriteAllText(nextSidecar, "new private sidecar");
AssertPrivate(nextSidecar);
File.Delete(nextSidecar);
void AssertPrivate(string path)
{
    var rules = new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier));
    if (rules.Cast<FileSystemAccessRule>().Any(rule => rule.IdentityReference.Value == group.Value))
        throw new Exception("A new database file inherited the CLI group's access.");
}
if (!wal.SequenceEqual(ReadShared(database + "-wal")) || !shm.SequenceEqual(ReadShared(database + "-shm")) ||
    !File.ReadAllBytes(certificate).SequenceEqual(new byte[] { 1, 2, 3, 4 }) || File.ReadAllText(protectedFile) != "preserve me") throw new Exception("State changed during repair.");
using (var reopened = new SqliteConnection(connectionString))
{
    reopened.Open();
    using var command = reopened.CreateCommand();
    command.CommandText = "SELECT value FROM state";
    if ((string?)command.ExecuteScalar() != "original identity") throw new Exception("Lost SQLite data.");
    command.CommandText = "INSERT INTO state VALUES('after repair')";
    command.ExecuteNonQuery();
}
db.Close();
// This path was created locally above and is never derived from user input.
if (!Path.GetFullPath(fixture).StartsWith(Path.GetFullPath(Path.GetTempPath()), StringComparison.OrdinalIgnoreCase)) throw new Exception("Unsafe cleanup.");
Directory.Delete(fixture, true);
Console.WriteLine("PASS: Windows ACL repair, disappearing temporary files, persistent errors, protected files, SQLite WAL/SHM, write access, and identity preservation (no elevation required).");
