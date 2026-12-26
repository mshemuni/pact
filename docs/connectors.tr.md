# Bağlayıcı yazmak

Bağlayıcı, bir ağda 802.1X ile oturum açmanın bir yoludur; örneğin kullanıcı adı ve parola ile. Bu kılavuz, pardus-connector'ı değiştirmeden kendi paketinizde nasıl bağlayıcı yazacağınızı gösterir. Kılavuzun [İngilizcesi](connectors.md) de var.

> **pardus-connector, 1.0 sürümünden önce başka paketlerdeki bağlayıcılara hiçbir söz vermez. Bir güncelleme sizinkini bozabilir.** Bu yüzden paketiniz, [aşağıdaki](#debian-paketi) gibi, pardus-connector'ın denediğiniz sürümlerine bağımlı olsun.

Kılavuz [`examples/pardus-connector-campus`](../examples/pardus-connector-campus) paketini adım adım anlatır. Pakette, gerçekte var olmayan bir kampüsün ağı için iki bağlayıcı var:

- `campus-account`: öğrenciler öğrenci numarası ve parolayla oturum açar.
- `campus-login`: bilgisayarda oturum açan kişi ağda da oturum açmış olur.

Biraz Python bilmeniz ve 802.1X'in ne olduğunu bilmeniz gerekir. Başlamak için örneğin klasörünü kopyalayın.

## Bağlayıcının görevi

Bir bağlayıcının üç görevi vardır:

1. Hangi **ayarlara** ihtiyacı olduğunu söyler. Komut, pencere ve terminal görünümü formlarını bundan oluşturur; yani arayüz yazmazsınız.
2. Doldurulan değerleri **denetler**.
3. Bunları **`EapSettings`** nesnesine çevirir: oturum açma yöntemi, ad, parola ya da sertifika ve RADIUS sunucusunun nasıl denetleneceği.

Gerisini pardus-connector yapar. Profili saklar, ayarları NetworkManager'a verir, bağlanır, kimin bağlantısının kullanılacağına karar verir, izin ister, yedek alır ve hataları gösterir. Bu yüzden bir bağlayıcı NetworkManager ile hiç konuşmaz ve sistemin hiçbir dosyasını değiştirmez.

**Kodunuz**, pardus-connector'ın hizmetinde **root olarak çalışır**. Şunları unutmayın:

- Bir ayarın değerini asla komut olarak çalıştırmayın ve hiçbir dosyaya gereğinden fazla güvenmeyin.
- Her iş için yeni bir nesne oluşturulur, bazen başka bir iş parçacığında. Bu yüzden nesnede hiçbir şey saklamayın.
- Hizmet ev dizinlerini göremez ve yalnızca kendi dizinlerine yazabilir. Sistemin dosyalarını yalnızca okuyabilir.

## Ad, etiket ve kapsam

```python src/campus_connector/account.py
class CampusAccount(Connector):
    name = "campus-account"
    label = N_("Campus account")
    domain = utils.TEXT_DOMAIN
    scopes = frozenset({Scope.USER})
```

- `name`, profillerde ve komutlarda geçen addır. Sonradan değiştirmeyin, çünkü kayıtlı profillerde bu ad yazar.
- `label`, insanların gördüğü addır ve İngilizce yazılır. `N_()` onu [çeviri](#çeviriler) için işaretler, `domain` de çevirilerin nerede olduğunu söyler.
- `scopes`, bir profilin kimin için olabileceğini söyler: `Scope.MACHINE` bilgisayarın kendisi, `Scope.USER` ise bir kişi ya da bilgisayarı kullanan herkestir.

## Ayarlar

```python src/campus_connector/account.py
    fields = (
        Field(
            "number",
            FieldKind.TEXT,
            N_("Student number"),
            help=N_("The eight digits on your student card."),
        ),
        Field("password", FieldKind.TEXT, N_("Password"), secret=True),
        utils.REALM,
        *SERVER_FIELDS,
    )
```

Her `Field` nesnesinin bir adı, bir türü ve bir etiketi vardır. Tür, formda ne görüneceğini ve kodunuza ne geleceğini belirler:

| Tür | Formda | Kodunuza gelen |
|---|---|---|
| `FieldKind.TEXT` | yazı satırı | `str` |
| `FieldKind.NUMBER` | yazı satırı | `int` ya da `float` |
| `FieldKind.BOOLEAN` | açma/kapama düğmesi | `bool` |
| `FieldKind.CHOICE` | `choices` listesi | `choices` içinden biri |
| `FieldKind.FILE` | dosya seçimi | pardus-connector'ın kendi kopyasının yolu |

Şunlar isteğe bağlıdır:

- `help`: alanın altındaki açıklama cümlesi.
- `required=False`: alan boş kalabilir.
- `default`: alan boşken geçerli olan değer.
- `secret=True`: parola. [Aşağıya](#gizli-bilgiler-ve-özel-anahtarlar) bakın.
- `private=True`: özel anahtar içeren dosya.

`SERVER_FIELDS`, RADIUS sunucusunun denetimi için pardus-connector'ın kendi üç ayarıdır: `ca_cert`, `server_name` ve `check_server`. Bunları her bağlayıcıda kullanın. Çevirileri hazırdır.

Yönetici her ayara varsayılan bir değer verebilir ya da ayarı kilitleyebilir; bunun için bağlayıcınızın bir şey yapması gerekmez. `/etc/pardus-connector/pardus-connector.ini` dosyasında aşağıdakiler varsa öğrenciler yalnızca numaralarını ve parolalarını yazar:

```ini
[defaults campus-account]
realm = campus.example.edu
server_name = radius.campus.example.edu
ca_cert = /etc/pardus-connector/campus-ca.pem
```

## Ayarları denetlemek

```python src/campus_connector/account.py
    def validate(self, settings: Mapping[str, object]) -> list[Problem]:
        problems = super().validate(settings) + server_problems(settings)
        wrong = {problem.field for problem in problems}
        if "number" not in wrong and not Checker.is_student_number(settings["number"]):
            problems.append(self.problem("number", N_("must have {count} digits"), count=utils.NUMBER_LENGTH))
        return problems
```

`validate()` yanlış olan her şeyi döndürür; her alan için en fazla bir `Problem`. Boş liste, ayarların doğru olduğu anlamına gelir.

- `super().validate()` eksik, bilinmeyen ya da türü yanlış olanları bulur. Her zaman önce onu çağırın.
- `server_problems()`, denetim kapatılmadıysa CA'yı ve sunucunun adını ister.
- `self.problem()` kendi sorununuzu oluşturur. Değerler metnin içine değil, `{count}` gibi yer tutuculara konur. Buraya asla bir ayarın değerini koymayın: parola olabilir.

`validate()` yanlış ayarlar için istisna fırlatmaz ve yalnızca bakar: hiçbir şeyi değiştirmez, ağı kullanmaz.

Kayıtlı profiller için de, her uygulandıklarında çağrılır. Bu yüzden bağlayıcınızın yeni bir sürümü daha katı olursa bilgisayarların ağ bağlantısı kesilebilir. Böyle bir denetimi `save_problems()` içine koyun: o yalnızca profilin kaydedilmesini engeller.

```python src/campus_connector/account.py
    def save_problems(self, settings: Mapping[str, object]) -> list[Problem]:
        return server_save_problems(settings)
```

`server_save_problems()`, sertifika olmayan bir `ca_cert` dosyasını reddeder. Profilin kimin için olduğuna bağlı denetimler için `scope_problems()` vardır.

## EAP ayarlarını oluşturmak

```python src/campus_connector/account.py
    def build(self, settings: Mapping[str, object], scope: Scope) -> EapSettings:
        values = self.with_defaults(settings)
        return campus_settings(values, values["number"], values["password"])
```

```python src/campus_connector/account.py
def campus_settings(values: Mapping[str, object], user: str, password: str) -> EapSettings:
    """How the campus network lets somebody in. ``values`` has the other settings, defaults included."""
    realm = values["realm"]
    return EapSettings(
        method=EapMethod.PEAP,
        inner_method=InnerMethod.MSCHAPV2,
        identity=f"{user}@{realm}",
        anonymous_identity=f"anonymous@{realm}",
        password=password,
        ca_cert=values["ca_cert"],
        server_name=values["server_name"],
        check_server=values["check_server"],
    )
```

`build()` yalnızca `validate()` tarafından kabul edilen ayarları alır. `with_defaults()` boş bırakılanları doldurur. Aynı ayarlar her zaman aynı sonucu vermelidir, çünkü pardus-connector sonucu NetworkManager'daki ayarlarla karşılaştırır.

Şu yöntemler kullanılabilir:

| `method` | Gerekenler |
|---|---|
| `EapMethod.PEAP` | `InnerMethod.MSCHAPV2` ve parola |
| `EapMethod.TTLS` | `InnerMethod.PAP` ya da `InnerMethod.MSCHAPV2`, ve parola |
| `EapMethod.TLS` | `client_cert` ve `private_key`, parola olmadan |

- `identity`, oturum açan addır. Bağlantı şifrelenmeden önce onun yerine `anonymous_identity` gönderilir; böylece yakındaki kimse adı okuyamaz.
- **Sunucu her zaman denetlensin.** Denetim olmazsa herkes aynı adla bir ağ kurup parola toplayabilir. Bu yüzden `check_server` değeri `False` değilse `EapSettings`, `ca_cert` ve `server_name` olmadan oluşturulamaz. Bunu yalnızca bir insan seçebilir, kodunuz asla.
- `EapSettings` yerine `None`, 802.1X kullanılmayacağı anlamına gelir.

## Gizli bilgiler ve özel anahtarlar

Gizli bilgiler yalnızca NetworkManager'ın bağlantısında durur ve onu yalnızca root okuyabilir. Profilin dosyasına asla yazılmazlar. Profil yeniden uygulandığında pardus-connector onları oradan geri alır. Bundan üç kural çıkar:

- Gizli bilginin adı, `EapSettings` içinde olduğu gibi `password` ya da `private_key_password` olur. Gizli bilgiye başka ad veren bir bağlayıcı yüklenmez.
- `build()` onu değiştirmeden iletir. Yoksa bir sonraki sefer değişmiş hali geri gelir ve bir kez daha değişir.
- Asla günlüğe, bir hataya ya da bir `Problem` nesnesine yazılmaz.

İnsanların seçtiği dosyalar pardus-connector'ın bir dizinine kopyalanır ve `build()` kopyanın yolunu alır. `private=True` ise kopyayı yalnızca root okuyabilir. NetworkManager'ın bazı sürümleri, tek bir kullanıcının bağlantısında böyle bir anahtarı kabul etmez. O zaman bunu pardus-connector bildirir; bağlayıcınızın bir şey yapması gerekmez.

Kendi günlüğünüz için `logging.getLogger(__name__)` kullanın ve İngilizce yazın. Günlüğü `journalctl -u pardus-connector` gösterir.

## İsteğe bağlı bölümler

### Ret sonrasında ne yapılacağı

```python src/campus_connector/account.py
    after_refusal = N_(
        "If you have a new campus password, enter it in the program Pardus Connector, "
        "or with `pardus-connector change {profile} --ask-password`."
    )
```

Ağ oturumu reddettiğinde insanlar bu metni görür. Bu metin varsa pencere ve terminal görünümü yeni parolayı da hemen sorar. Yeni bir parola işe yaramayacaksa bunu yazmayın.

### Bilgisayardaki oturumu kullanmak

```python src/campus_connector/login.py
class CampusLogin(Connector):
    name = "campus-login"
    label = N_("Campus login (single sign-on)")
    domain = utils.TEXT_DOMAIN
    scopes = frozenset({Scope.USER})
    fields = (utils.REALM, *SERVER_FIELDS)
    from_login = True
```

```python src/campus_connector/login.py
    def build(self, settings: Mapping[str, object], scope: Scope) -> None:
        return None  # nobody has logged in yet

    def build_from_login(self, settings: Mapping[str, object], login: Login) -> EapSettings:
        # What was typed at the login screen: ayse, ayse@example.edu or EXAMPLE\ayse.
        user = login.name.rpartition("\\")[2].partition("@")[0]
        return campus_settings(self.with_defaults(settings), user, login.password)
```

`from_login = True` ile `build()` bir şey vermez; biri ekranda oturum açtığında ya da kilidi açtığında `build_from_login()` çağrılır. `login.name` kişinin yazdığı ad, `login.person` hesabın bu bilgisayardaki adı, `login.password` ise parolasıdır.

- Yalnızca bilgisayarın dışından gelen hesaplar sayılır, örneğin bir etki alanının hesapları. Bilgisayarın kendi hesaplarının parolası asla iletilmez.
- Bağlantı yalnızca o kişi içindir. Kişi oturumu kapattığında pardus-connector bağlantıyı parolayla birlikte siler ve asla yedeklemez.
- Tek kapsam `Scope.USER` olabilir.
- Bir oturumu kullanamıyorsanız `None` döndürün.

### Önce bir şey almak

`prepare()`, profil her uygulandığında `build()` çağrısından hemen önce çağrılır. Ayarlarda olmayan bir şeyi alabilir, örneğin bir CA'dan sertifika. Dakikalarca sürebilir. Başarısız olursa kendi hatanızı fırlatır:

```python
class TicketOfficeClosed(PardusConnectorError):
    code = "ticket-office-closed"
    template = N_("{office} gave no certificate: {reason}")
    domain = utils.TEXT_DOMAIN
```

Bundan sonra `raise TicketOfficeClosed(office="ca.campus.example.edu", reason="…")` metni her kullanıcıya kendi dilinde gösterir. `src/pardus_connector/connectors/enrolled.py` dosyasındaki `EnrolledCertificateSSO` bunu yapan bir bağlayıcıdır.

## Çeviriler

pardus-connector İngilizce ve Türkçe konuşur. Her metni `N_()` içinde İngilizce yazın ve `po/tr.po` dosyasında çevirin. Şu komutlar metinleri toplar ve yenilerini o dosyaya ekler:

```bash
sudo apt install gettext
```

```bash
xgettext --language=Python --keyword=N_ --from-code=UTF-8 --add-location=file --no-wrap --output=messages.pot src/campus_connector/*.py
```

```bash
msgmerge --update --no-wrap --backup=none po/tr.po messages.pot
```

Paket, çevirileri `/usr/share/locale/tr/LC_MESSAGES/pardus-connector-campus.mo` olarak kurar. Dosyanın adı, bağlayıcının `domain` değeridir. Çevirisi olmayan bir metin, pardus-connector'da çevirisi yoksa İngilizce gösterilir.

## Bulunmak

pardus-connector bağlayıcıları bir Python giriş noktasıyla (entry point) bulur:

```toml pyproject.toml
[project.entry-points."pardus_connector.connectors"]
campus-account = "campus_connector.account:CampusAccount"
campus-login = "campus_connector.login:CampusLogin"
```

Soldaki ad, bağlayıcının `name` değeri olmalıdır ve başka hiçbir bağlayıcıda bulunmamalıdır. Bu yüzden adı kurumunuzun adıyla başlatın. Yüklenemeyen bir bağlayıcı atlanır; nedeni hizmetin günlüğünde yazar.

## Testler

Bir bağlayıcıyı test etmek için ne ağ ne de pardus-connector'ın hizmeti gerekir:

```python tests/test_campus.py
def test_an_account():
    connector = CampusAccount()
    assert connector.validate(ACCOUNT) == []
    eap = connector.build(ACCOUNT, Scope.USER)
    assert (eap.identity, eap.anonymous_identity) == ("20260001@campus.example.edu", "anonymous@campus.example.edu")
    assert eap.password == "s3cret" and "s3cret" not in repr(eap)
```

Testleri, pardus-connector kurulu bir Pardus 25'te, paketinizin klasöründe çalıştırın:

```bash
sudo apt install python3-venv python3-setuptools python3-pytest
```

```bash
python3 -m venv --system-site-packages .venv
```

```bash
.venv/bin/pip install --no-build-isolation --no-deps -e .
```

```bash
.venv/bin/python -m pytest
```

## Debian paketi

Örneğin `debian` klasöründe bir paket için gereken her şey var. Bağlayıcıya özgü iki şey vardır. Birincisi `debian/control` içindedir, denediğiniz sürümler:

```text debian/control
 pardus-connector (>= 0.3.0),
 pardus-connector (<< 0.4),
```

İkincisi `debian/pardus-connector-campus.triggers` dosyasıdır. Hizmet, bağlayıcıları yalnızca başlarken arar. Bu satır, paketiniz kurulduğunda, yükseltildiğinde ya da kaldırıldığında hizmeti yeniden başlatır. Bu sırada bağlantılar kesilmez:

```text debian/pardus-connector-campus.triggers
activate-noawait pardus-connector-connectors
```

Paketi oluşturun; bu, testleri de çalıştırır:

```bash
sudo apt install build-essential debhelper dh-python gettext pybuild-plugin-pyproject python3-all
```

```bash
dpkg-buildpackage -us -uc -b
```

Kurun:

```bash
sudo apt install ../pardus-connector-campus_1.0_all.deb
```

Şimdi bu komut, bağlayıcınızı ayarlarıyla gösterir:

```bash
pardus-connector connectors campus-account
```

Orada değilse nedeni hizmetin günlüğündedir:

```bash
journalctl -u pardus-connector -n 30
```

Biri paketinizi kaldırırsa profiller kalır. Var olan bağlantılar çalışmaya devam eder; yalnızca bilgisayardaki oturumdan gelen bağlantı, her zamanki gibi oturum kapanınca biter. Paket yeniden kurulana kadar böyle bir profil yalnızca silinebilir.

## Kullanabileceğiniz adlar

Yalnızca bunları kullanın. pardus-connector'daki diğer her şey kendisine aittir ve daha sık değişir. 1.0 sürümünden önce bunlar da değişebilir.

| Modül | Adlar |
|---|---|
| `pardus_connector.connectors` | `Connector`, `Field`, `FieldKind`, `Problem`, `Scope`, `EapSettings`, `EapMethod`, `InnerMethod`, `Login`, `discover` |
| `pardus_connector.connectors.server` | `SERVER_FIELDS`, `server_problems`, `server_save_problems` |
| `pardus_connector.errors` | `PardusConnectorError` |
| `pardus_connector.i18n` | `N_` |

`Connector` sınıfında şunları kullanabilir ve kendinize göre yazabilirsiniz:

- `name`, `label`, `domain`, `scopes`, `fields`, `after_refusal` ve `from_login` nitelikleri;
- `validate`, `scope_problems`, `save_problems`, `prepare`, `build` ve `build_from_login` metotları.

`problem`, `with_defaults` ve `is_missing` metotlarını yalnızca kullanın, değiştirmeyin.

pardus-connector'ın lisansı AGPL-3.0-or-later'dır; örneğinki de öyle.
