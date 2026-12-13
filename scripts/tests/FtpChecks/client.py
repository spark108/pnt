import ftplib
import hashlib
import io
import ssl
import sys

port, node, directory = int(sys.argv[1]), sys.argv[2], sys.argv[3]
plain = ftplib.FTP()
plain.connect("127.0.0.1", port, timeout=20)
try:
    plain.login("admin", "ftp-test-password")
    raise AssertionError("Plaintext authentication was accepted")
except ftplib.error_perm as error:
    assert str(error).startswith("534"), error
plain.close()

context = ssl._create_unverified_context()  # Isolated generated test certificate.
ftp = ftplib.FTP_TLS(context=context)
ftp.connect("127.0.0.1", port, timeout=30)
ftp.auth()
try:
    ftp.login("admin", "wrong")
    raise AssertionError("Wrong password accepted")
except ftplib.error_perm:
    pass
ftp.login("admin", "ftp-test-password")
try:
    ftp.prot_c()
    raise AssertionError("Clear data protection was accepted")
except ftplib.error_perm:
    pass
ftp.prot_p()
assert ftp.sendcmd("EPSV").startswith("229")
assert node in ftp.nlst(), "Virtual node directory missing"
ftp.cwd("/" + node)
assert directory.split("/")[1] in ftp.nlst(), "Node filesystem root missing"
ftp.cwd("/" + node + directory)
assert directory in ftp.pwd()
ftp.mkd("Каталог проверки")
native_created = dict(ftp.mlsd())["Каталог проверки"]["create"]
assert native_created.isdigit() and len(native_created) == 14 and native_created != "19700101000000"
ftp.cwd("Каталог проверки")
data = bytes(range(256)) * 12001
ftp.storbinary("STOR тест.bin", io.BytesIO(data))
items = dict(ftp.mlsd())
assert int(items["тест.bin"]["size"]) == len(data)
received = io.BytesIO()
ftp.retrbinary("RETR тест.bin", received.write)
assert hashlib.sha256(received.getvalue()).digest() == hashlib.sha256(data).digest()
received = io.BytesIO()
ftp.retrbinary("RETR тест.bin", received.write, rest=12345)
assert received.getvalue() == data[12345:]
ftp.storbinary("STOR тест.bin", io.BytesIO(b"replacement"), rest=123)
received = io.BytesIO()
ftp.retrbinary("RETR тест.bin", received.write)
assert received.getvalue() == data[:123] + b"replacement"
ftp.rename("тест.bin", "renamed.bin")
assert ftp.size("renamed.bin") == 134
ftp.delete("renamed.bin")
ftp.cwd("..")
ftp.rmd("Каталог проверки")
try:
    ftp.sendcmd("PORT 127,0,0,1,1,1")
    raise AssertionError("FTP bounce/active mode accepted")
except ftplib.error_perm:
    pass
if len(sys.argv) > 4 and sys.argv[4] == "storage":
    ftp.cwd("/")
    root_facts = dict(ftp.mlsd())
    assert root_facts["PNT Storage"]["create"] != "19700101000000"
    assert root_facts[node]["create"] != "19700101000000"
    assert "PNT Storage" in ftp.nlst()
    ftp.cwd("/PNT Storage")
    assert dict(ftp.mlsd())["general"]["create"] != "19700101000000"
    assert set(ftp.nlst()) == {"system", "general"}
    ftp.cwd("system/.pnt")
    assert "cluster.json" in ftp.nlst() and "local" not in ftp.nlst()
    try:
        ftp.cwd("local")
        raise AssertionError("FTPS exposed owner-only system files")
    except ftplib.error_perm:
        pass
    ftp.cwd("/PNT Storage/general")
    ftp.mkd("Общие отчёты")
    created = dict(ftp.mlsd())["Общие отчёты"]["create"]
    assert created.isdigit() and len(created) == 14 and created != "19700101000000"
    ftp.rename("Общие отчёты", "Переименованные отчёты")
    assert dict(ftp.mlsd())["Переименованные отчёты"]["create"] == created
    ftp.rename("Переименованные отчёты", "Общие отчёты")
    ftp.cwd("Общие отчёты")
    assert ftp.pwd() == "/PNT Storage/general/Общие отчёты"
    ftp.storbinary("STOR отчёт.bin", io.BytesIO(data))
    assert ftp.size("отчёт.bin") == len(data)
    received = io.BytesIO()
    ftp.retrbinary("RETR отчёт.bin", received.write, rest=123)
    assert received.getvalue() == data[123:]
    ftp.storbinary("STOR отчёт.bin", io.BytesIO(b"new"), rest=123)
    received = io.BytesIO()
    ftp.retrbinary("RETR отчёт.bin", received.write)
    assert received.getvalue() == data[:123] + b"new"
    for action in (
        lambda: ftp.rename("отчёт.bin", "/" + node + directory + "/moved.bin"),
        lambda: ftp.rmd("отчёт.bin"),
        lambda: ftp.delete("/PNT Storage/system"),
        lambda: ftp.mkd("/PNT Storage/system/forbidden"),
    ):
        try:
            action()
            raise AssertionError("FTP accepted a forbidden Storage mutation")
        except ftplib.error_perm:
            pass
    ftp.rename("отчёт.bin", "renamed.bin")
    ftp.delete("renamed.bin")
    ftp.cwd("..")
    ftp.rmd("Общие отчёты")
    print("PASS: FTPS Storage root, Unicode, ranges, resumed write, protected roots and cross-volume rename rejection.")
ftp.quit()
print("PASS: Python ftplib.FTP_TLS interoperates through a routed PNT endpoint.")
