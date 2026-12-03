// ============================================================================
//  ALERT CATALOG: what the common Wazuh alerts mean, in plain words
// ============================================================================
// One entry per kind of alert. An alert gets the first entry that lists its
// rule ID in `rules`; if none does, the first entry that shares one of its
// rule groups in `groups`. Rule IDs are from the default Wazuh 4.14 ruleset.
//
//   title  short name of the alert
//   what   what the alert means
//   why    what usually causes it (harmless and not)
//   check  first things to look at
//
// Add your own rules (100000+) here: copy an entry and change it.

const CATALOG = [
  // ------------------------------------------------------------ logins: SSH / Linux
  {
    id: 'login-success-after-failures', rules: [40112],
    en: {
      title: 'Successful login after many failures',
      what: 'The same source failed to log in several times and then succeeded. Wazuh correlates the earlier failed logins with a later successful one.',
      why: 'Either a user who mistyped the password a few times, or a password-guessing attack that found the right password. Treat it as a possible account takeover until the user confirms.',
      check: ['Ask the account owner whether this login was theirs, and whether the source address is known.', 'Look at what the session did after the login (shell history, sudo, new files, new users).', 'If it was not the user: end the session, reset the password and block the address.'],
    },
    tr: {
      title: 'Çok sayıda başarısız denemeden sonra başarılı oturum',
      what: 'Aynı kaynak birkaç kez oturum açmayı denedi, başaramadı ve ardından başardı. Wazuh önceki başarısız denemeleri sonraki başarılı oturumla ilişkilendirir.',
      why: 'Parolasını birkaç kez yanlış yazan bir kullanıcı olabilir; ya da doğru parolayı bulan bir parola deneme saldırısı. Kullanıcı doğrulayana kadar hesabın ele geçirilmiş olabileceğini varsayın.',
      check: ['Hesap sahibine oturumu kendisinin açıp açmadığını ve kaynak adresi tanıyıp tanımadığını sorun.', 'Oturum açıldıktan sonra yapılanlara bakın (shell geçmişi, sudo, yeni dosyalar, yeni kullanıcılar).', 'Kullanıcı değilse: oturumu sonlandırın, parolayı değiştirin ve adresi engelleyin.'],
    },
  },
  {
    id: 'brute-force', rules: [5712, 5720, 5763, 5719, 5551, 40111, 2502, 11210, 11251, 3357, 9820, 30310, 31316, 31510, 87302],
    en: {
      title: 'Brute force (many failed logins from one source)',
      what: 'Many failed logins arrived from the same source in a short time. This rule fires on top of the single "failed login" alerts once a threshold is passed.',
      why: 'On an internet-facing server this is almost always an automated bot trying common user names and passwords, and it happens every day. From an internal address it is more often a service or script with an old password.',
      check: ['Check whether any login from this address succeeded.', 'Internet address: block it (firewall, fail2ban, active response) and consider key-only logins.', 'Internal address: find the machine and the service that keeps trying.'],
    },
    tr: {
      title: 'Kaba kuvvet (tek kaynaktan çok sayıda başarısız oturum)',
      what: 'Aynı kaynaktan kısa sürede çok sayıda başarısız oturum açma denemesi geldi. Bu kural, tekil "başarısız oturum" alarmları bir eşiği geçince tetiklenir.',
      why: 'İnternete açık bir sunucuda bu neredeyse her zaman yaygın kullanıcı adı ve parolaları deneyen otomatik bir bottur ve her gün görülür. İç ağdan geliyorsa çoğunlukla eski parolayla çalışan bir servis veya script kaynaklıdır.',
      check: ['Bu adresten başarılı bir oturum açılıp açılmadığını kontrol edin.', 'İnternet adresi ise: engelleyin (güvenlik duvarı, fail2ban, active response) ve yalnızca anahtarla girişi değerlendirin.', 'İç ağ adresi ise: sürekli deneyen makineyi ve servisi bulun.'],
    },
  },
  {
    id: 'ssh-invalid-user', rules: [5710, 11203, 9902],
    en: {
      title: 'Login attempt with a user that does not exist',
      what: 'Someone tried to log in with a user name that is not on the system (for example admin, test, oracle).',
      why: 'Typical background noise from internet scanners guessing user names. Sometimes a typo, or a script still using a deleted account.',
      check: ['A handful per day from the internet is normal; see whether it turns into a brute force alert.', 'From an internal address: find out who or what is using that user name.'],
    },
    tr: {
      title: 'Var olmayan kullanıcıyla oturum açma denemesi',
      what: 'Sistemde bulunmayan bir kullanıcı adıyla (örneğin admin, test, oracle) oturum açılmaya çalışıldı.',
      why: 'Kullanıcı adı tahmin eden internet tarayıcılarının olağan gürültüsüdür. Bazen yazım hatası ya da silinmiş bir hesabı hâlâ kullanan bir script olabilir.',
      check: ['İnternetten günde birkaç tane olması normaldir; kaba kuvvet alarmına dönüşüp dönüşmediğine bakın.', 'İç ağ adresinden geliyorsa: bu kullanıcı adını kimin veya neyin kullandığını bulun.'],
    },
  },
  {
    id: 'login-failed', rules: [5716, 5760, 5758, 5503, 2501, 51003, 11204, 9801, 9903, 3332, 31315, 87301, 7410],
    en: {
      title: 'Failed login',
      what: 'A login with an existing user failed: wrong password, wrong key, or too many attempts in one connection.',
      why: 'Usually a mistyped or expired password, or a script with old credentials. Many of them from one source is a password-guessing attack.',
      check: ['Check whether the user and the source address are expected.', 'If it repeats from the same source, treat it as brute force.'],
    },
    tr: {
      title: 'Başarısız oturum açma',
      what: 'Var olan bir kullanıcıyla oturum açma başarısız oldu: yanlış parola, yanlış anahtar ya da tek bağlantıda çok fazla deneme.',
      why: 'Çoğunlukla yanlış yazılmış veya süresi dolmuş parola, ya da eski kimlik bilgisiyle çalışan bir script. Aynı kaynaktan çok sayıda gelmesi parola deneme saldırısıdır.',
      check: ['Kullanıcının ve kaynak adresin beklenen olup olmadığını kontrol edin.', 'Aynı kaynaktan tekrarlanıyorsa kaba kuvvet olarak değerlendirin.'],
    },
  },
  {
    id: 'ssh-recon', rules: [5701, 5706, 5702, 5703, 5762, 2551, 40601, 11252],
    en: {
      title: 'Scan or probe of a network service',
      what: 'A source connected to the service without really logging in: it only read the banner, sent a bad protocol version, dropped the connection, or contacted many ports.',
      why: 'Internet-wide scanners (Shodan, Censys, botnets) do this all day. Internally it is usually a vulnerability scanner or monitoring tool.',
      check: ['Known scanner or monitoring system: no action, consider excluding its address.', 'Otherwise check whether the same source went on to failed logins or web attacks.'],
    },
    tr: {
      title: 'Ağ servisine tarama veya yoklama',
      what: 'Bir kaynak servise gerçekten oturum açmadan bağlandı: yalnızca banner okudu, hatalı protokol sürümü gönderdi, bağlantıyı kesti ya da çok sayıda porta bağlandı.',
      why: 'İnternet genelindeki tarayıcılar (Shodan, Censys, botnetler) bunu gün boyu yapar. İç ağda genellikle bir zafiyet tarayıcısı ya da izleme aracıdır.',
      check: ['Bilinen tarayıcı veya izleme sistemi ise: işlem gerekmez, adresini hariç tutmayı düşünün.', 'Değilse aynı kaynağın başarısız oturumlara veya web saldırılarına geçip geçmediğine bakın.'],
    },
  },
  {
    id: 'system-account-login', rules: [40101, 2504],
    en: {
      title: 'Login by a system account or a forbidden root login',
      what: 'An account that should never log in interactively (daemon, bin, www-data, nobody…) logged in, or root tried to log in where root logins are not allowed.',
      why: 'Service accounts have no reason to open a session, so this often means an attacker gave the account a shell or password. Rarely an administrator testing something.',
      check: ['Check the account in /etc/passwd: does it have a login shell, and was its password or key changed recently?', 'Review what the session did, and where it came from.', 'If nobody can explain it, treat the system as compromised.'],
    },
    tr: {
      title: 'Sistem hesabıyla oturum veya yasak root oturumu',
      what: 'Etkileşimli oturum açmaması gereken bir hesap (daemon, bin, www-data, nobody…) oturum açtı ya da root, root girişine izin verilmeyen bir yerden girmeyi denedi.',
      why: 'Servis hesaplarının oturum açması için bir neden yoktur; bu çoğu zaman bir saldırganın hesaba shell veya parola verdiğini gösterir. Nadiren bir yöneticinin testidir.',
      check: ['/etc/passwd içinde hesaba bakın: oturum shell\'i var mı, parolası veya anahtarı yakın zamanda değişti mi?', 'Oturumun ne yaptığını ve nereden geldiğini inceleyin.', 'Kimse açıklayamıyorsa sistemi ele geçirilmiş kabul edin.'],
    },
  },
  {
    id: 'login-success', rules: [5715, 5501, 5502, 11205, 9904, 7415, 7420, 50105],
    en: {
      title: 'Successful login or session',
      what: 'A user logged in, or a login session was opened or closed (SSH, PAM, FTP, cron and sudo also open PAM sessions).',
      why: 'Normal activity; these are logged for the audit trail. Worth a look only for an unusual user, source address or time.',
      check: ['Check the user, the source address and the time against what is normal for this system.'],
    },
    tr: {
      title: 'Başarılı oturum',
      what: 'Bir kullanıcı oturum açtı ya da bir oturum açıldı/kapandı (SSH, PAM, FTP; cron ve sudo da PAM oturumu açar).',
      why: 'Olağan etkinliktir; denetim izi için kaydedilir. Yalnızca alışılmadık bir kullanıcı, kaynak adres veya saat varsa bakmaya değer.',
      check: ['Kullanıcıyı, kaynak adresi ve saati bu sistem için normal olanla karşılaştırın.'],
    },
  },
  // ------------------------------------------------------------ privileges and accounts (Linux)
  {
    id: 'sudo-failed', rules: [5401, 5404, 5405, 5301, 5302],
    en: {
      title: 'Failed sudo or su',
      what: 'A user tried to become root (or another user) with sudo or su and failed: wrong password, or the user is not in the sudoers file.',
      why: 'Usually a mistyped password. A user who is not allowed to use sudo trying it, or three failures in a row, can be someone exploring a compromised account.',
      check: ['See which user and which command (the log line shows both).', 'Ask the user; if the account should not be using sudo at all, look at its other activity.'],
    },
    tr: {
      title: 'Başarısız sudo veya su',
      what: 'Bir kullanıcı sudo veya su ile root (ya da başka kullanıcı) olmayı denedi ve başaramadı: yanlış parola ya da kullanıcı sudoers dosyasında yok.',
      why: 'Genellikle yanlış yazılmış paroladır. Sudo yetkisi olmayan bir kullanıcının denemesi ya da art arda üç başarısızlık, ele geçirilmiş bir hesabı kurcalayan biri olabilir.',
      check: ['Hangi kullanıcı ve hangi komut olduğuna bakın (log satırında ikisi de var).', 'Kullanıcıya sorun; hesabın hiç sudo kullanmaması gerekiyorsa diğer etkinliklerine bakın.'],
    },
  },
  {
    id: 'sudo-success', rules: [5402, 5407, 5403, 5303, 5304, 5305],
    en: {
      title: 'sudo or su used',
      what: 'A user ran a command as root (or another user) with sudo or su. "First time" means Wazuh had not seen this user do it before on this system.',
      why: 'Normal for administrators and for automation (Ansible, backup scripts). It matters when the user is not an administrator or the command is unusual.',
      check: ['Read the command in the log line (COMMAND=...).', 'For a "first time" alert, confirm the user is supposed to have sudo rights.'],
    },
    tr: {
      title: 'sudo veya su kullanıldı',
      what: 'Bir kullanıcı sudo veya su ile root (ya da başka kullanıcı) olarak komut çalıştırdı. "İlk kez" ifadesi, Wazuh\'un bu kullanıcıyı bu sistemde daha önce bunu yaparken görmediği anlamına gelir.',
      why: 'Yöneticiler ve otomasyon (Ansible, yedekleme scriptleri) için olağandır. Kullanıcı yönetici değilse ya da komut alışılmadıksa önemlidir.',
      check: ['Log satırındaki komutu okuyun (COMMAND=...).', '"İlk kez" alarmında kullanıcının sudo yetkisi olması gerektiğini doğrulayın.'],
    },
  },
  {
    id: 'attack-then-user-added', rules: [40501],
    en: {
      title: 'Attack followed by a new user account',
      what: 'Wazuh saw attack alerts from a source and shortly afterwards a new user was created on the same system. This is the highest alert level.',
      why: 'The classic pattern of a successful break-in: the attacker gets in and creates an account to come back. A coincidence with planned admin work is possible but must be proven.',
      check: ['Find the new account and who created it; disable it until confirmed.', 'Review the attack alerts just before it and any successful login from that source.', 'If not confirmed as planned work, start incident response for this system.'],
    },
    tr: {
      title: 'Saldırının ardından yeni kullanıcı hesabı',
      what: 'Wazuh bir kaynaktan saldırı alarmları gördü ve kısa süre sonra aynı sistemde yeni bir kullanıcı oluşturuldu. Bu en yüksek alarm seviyesidir.',
      why: 'Başarılı bir sızmanın klasik izidir: saldırgan içeri girer ve geri dönebilmek için hesap açar. Planlı bir yönetim işiyle çakışma mümkündür ama kanıtlanmalıdır.',
      check: ['Yeni hesabı ve kimin oluşturduğunu bulun; doğrulanana kadar devre dışı bırakın.', 'Hemen öncesindeki saldırı alarmlarını ve o kaynaktan başarılı oturum olup olmadığını inceleyin.', 'Planlı iş olduğu doğrulanmazsa bu sistem için olay müdahalesini başlatın.'],
    },
  },
  {
    id: 'linux-account-change', rules: [5901, 5902, 5903, 5904, 2960, 2961, 5555],
    en: {
      title: 'User or group added, changed or deleted (Linux)',
      what: 'A local user or group was created, changed or removed, a user was added to a group (for example sudo), or a password was changed.',
      why: 'Normal during onboarding, offboarding and package installs (many packages create a service user). Unexpected accounts, especially with sudo membership, are a common way for attackers to keep access.',
      check: ['Check who made the change (sudo and auth logs around the same time).', 'Confirm there is a request or a package install behind it.', 'For new accounts: check UID, shell and group membership.'],
    },
    tr: {
      title: 'Kullanıcı veya grup eklendi, değişti ya da silindi (Linux)',
      what: 'Yerel bir kullanıcı veya grup oluşturuldu, değiştirildi ya da silindi; bir kullanıcı bir gruba (örneğin sudo) eklendi veya bir parola değiştirildi.',
      why: 'İşe giriş/çıkış işlemlerinde ve paket kurulumlarında olağandır (birçok paket servis kullanıcısı oluşturur). Beklenmeyen, özellikle sudo üyeliği olan hesaplar saldırganların erişimi korumak için sık kullandığı yoldur.',
      check: ['Değişikliği kimin yaptığına bakın (aynı saatlerdeki sudo ve auth logları).', 'Arkasında bir talep ya da paket kurulumu olduğunu doğrulayın.', 'Yeni hesaplarda UID, shell ve grup üyeliğini kontrol edin.'],
    },
  },
  {
    id: 'package-change', rules: [2901, 2902, 2903, 2904, 2932, 2933, 2934, 60610, 60611, 60612],
    en: {
      title: 'Software installed, updated or removed',
      what: 'The package manager (dpkg/apt, yum/dnf) or Windows Installer installed, updated or removed software.',
      why: 'Mostly patching and automatic updates, which produce many of these at once on many servers. Unplanned installs of tools such as nmap, netcat or compilers on a production server deserve a question.',
      check: ['Check the package name in the log line and whether a patch window or deployment was running.', 'For an unexpected package, find who installed it (sudo log at the same time).'],
    },
    tr: {
      title: 'Yazılım kuruldu, güncellendi veya kaldırıldı',
      what: 'Paket yöneticisi (dpkg/apt, yum/dnf) ya da Windows Installer bir yazılımı kurdu, güncelledi veya kaldırdı.',
      why: 'Çoğunlukla yama ve otomatik güncellemelerdir; birçok sunucuda aynı anda çok sayıda alarm üretir. Üretim sunucusuna plansız olarak nmap, netcat veya derleyici gibi araçların kurulması sorgulanmalıdır.',
      check: ['Log satırındaki paket adına ve o sırada yama penceresi ya da dağıtım olup olmadığına bakın.', 'Beklenmeyen bir paket için kimin kurduğunu bulun (aynı saatteki sudo logu).'],
    },
  },
  {
    id: 'crontab-change', rules: [2832, 2833, 2834],
    en: {
      title: 'Crontab changed',
      what: 'A user\'s scheduled jobs (crontab) were edited. A separate, higher rule fires when it is root\'s crontab.',
      why: 'Administrators and deployments change cron jobs regularly. Attackers also use cron to keep access or to restart a miner, so an unexplained change to root\'s crontab matters.',
      check: ['List the crontab (crontab -l -u <user>) and look for entries nobody recognises, especially ones that download or run scripts from /tmp.', 'Find who made the change.'],
    },
    tr: {
      title: 'Crontab değişti',
      what: 'Bir kullanıcının zamanlanmış görevleri (crontab) düzenlendi. Root\'un crontab\'ı değiştiğinde ayrı ve daha yüksek seviyeli bir kural tetiklenir.',
      why: 'Yöneticiler ve dağıtımlar cron görevlerini düzenli olarak değiştirir. Saldırganlar da erişimi korumak ya da madenci yazılımı yeniden başlatmak için cron kullanır; root crontab\'ındaki açıklanamayan değişiklik önemlidir.',
      check: ['Crontab\'ı listeleyin (crontab -l -u <kullanıcı>) ve kimsenin tanımadığı, özellikle /tmp\'den script indiren veya çalıştıran satırlara bakın.', 'Değişikliği kimin yaptığını bulun.'],
    },
  },
  // ------------------------------------------------------------ file integrity
  {
    id: 'fim-modified', rules: [550],
    en: {
      title: 'Monitored file changed (file integrity)',
      what: 'File integrity monitoring (syscheck) found that the content, owner or permissions of a monitored file changed. The alert shows the file and what changed.',
      why: 'Updates, configuration management and admins editing config files cause most of these; after patching, many servers report the same files. Unexpected changes to /etc/passwd, /etc/shadow, sudoers, SSH keys, web files or system binaries are the ones to worry about.',
      check: ['Look at the file path and the changed attributes; with who-data or report_changes enabled the alert also shows who and what.', 'Match it to a planned change or a package update.', 'If unexplained, compare the file with a backup or the package version.'],
    },
    tr: {
      title: 'İzlenen dosya değişti (dosya bütünlüğü)',
      what: 'Dosya bütünlüğü izleme (syscheck), izlenen bir dosyanın içeriğinin, sahibinin veya izinlerinin değiştiğini tespit etti. Alarm dosyayı ve neyin değiştiğini gösterir.',
      why: 'Çoğu güncellemelerden, yapılandırma yönetiminden ve yöneticilerin ayar dosyalarını düzenlemesinden kaynaklanır; yama sonrası birçok sunucu aynı dosyaları bildirir. /etc/passwd, /etc/shadow, sudoers, SSH anahtarları, web dosyaları veya sistem ikili dosyalarındaki beklenmeyen değişiklikler asıl endişe edilecek olanlardır.',
      check: ['Dosya yoluna ve değişen özelliklere bakın; who-data veya report_changes açıksa alarm kimin ve neyin değiştiğini de gösterir.', 'Planlı bir değişiklik ya da paket güncellemesiyle eşleştirin.', 'Açıklanamıyorsa dosyayı yedekle veya paket sürümüyle karşılaştırın.'],
    },
  },
  {
    id: 'fim-added-deleted', rules: [553, 554],
    en: {
      title: 'File added or deleted in a monitored folder',
      what: 'File integrity monitoring saw a new file appear in, or a file disappear from, a monitored directory.',
      why: 'Package updates, log rotation and deployments add and remove files all the time. New executables or scripts in system folders, web roots or startup locations, and deleted logs, are the suspicious cases.',
      check: ['Look at the path: is it a place where files normally come and go?', 'For a new file in a sensitive place, check its owner, time and content (or hash).'],
    },
    tr: {
      title: 'İzlenen klasöre dosya eklendi veya silindi',
      what: 'Dosya bütünlüğü izleme, izlenen bir dizinde yeni bir dosyanın belirdiğini ya da bir dosyanın kaybolduğunu gördü.',
      why: 'Paket güncellemeleri, log döndürme ve dağıtımlar sürekli dosya ekler ve siler. Sistem klasörlerinde, web kök dizinlerinde veya başlangıç konumlarında yeni çalıştırılabilir dosyalar ya da scriptler ile silinen loglar şüpheli durumlardır.',
      check: ['Yola bakın: dosyaların normalde gelip gittiği bir yer mi?', 'Hassas bir yerdeki yeni dosyanın sahibini, zamanını ve içeriğini (veya hash değerini) kontrol edin.'],
    },
  },
  {
    id: 'fim-registry', rules: [594, 597, 598, 750, 751, 752],
    en: {
      title: 'Windows registry changed',
      what: 'File integrity monitoring found that a monitored registry key or value was added, changed or deleted.',
      why: 'Windows updates, software installs and group policy change the registry constantly. Changes under Run/RunOnce, Services, Winlogon or security settings can be a program making itself start automatically.',
      check: ['Look at the key path. Autostart and service keys deserve a check; most others are routine.', 'Match the time to an update or install.'],
    },
    tr: {
      title: 'Windows kayıt defteri değişti',
      what: 'Dosya bütünlüğü izleme, izlenen bir kayıt defteri anahtarının veya değerinin eklendiğini, değiştiğini ya da silindiğini tespit etti.',
      why: 'Windows güncellemeleri, yazılım kurulumları ve grup ilkeleri kayıt defterini sürekli değiştirir. Run/RunOnce, Services, Winlogon veya güvenlik ayarları altındaki değişiklikler kendini otomatik başlatan bir program olabilir.',
      check: ['Anahtar yoluna bakın. Otomatik başlatma ve servis anahtarları kontrol edilmeli; diğerlerinin çoğu rutindir.', 'Zamanı bir güncelleme veya kurulumla eşleştirin.'],
    },
  },
  // ------------------------------------------------------------ system state
  {
    id: 'rootkit', rules: [521, 510, 513, 518],
    en: {
      title: 'Rootcheck anomaly (possible rootkit or malware)',
      what: 'The rootcheck scan found something that looks like hidden files, hidden processes, hidden ports or a known malware trace.',
      why: 'Rule 510 has many false positives: short-lived processes, files that change during the scan, container file systems. "Possible kernel level rootkit" (521) and repeated findings for the same item are more serious.',
      check: ['Read the finding in the log line (which file, process or port).', 'Check whether it repeats on the next scan; one-off findings are usually timing.', 'For a repeated or kernel-level finding, examine the system with offline tools.'],
    },
    tr: {
      title: 'Rootcheck anomalisi (olası rootkit veya zararlı yazılım)',
      what: 'Rootcheck taraması gizli dosya, gizli süreç, gizli port ya da bilinen bir zararlı yazılım izine benzeyen bir şey buldu.',
      why: '510 numaralı kural çok yanlış alarm üretir: kısa ömürlü süreçler, tarama sırasında değişen dosyalar, konteyner dosya sistemleri. "Possible kernel level rootkit" (521) ve aynı öğe için tekrarlayan bulgular daha ciddidir.',
      check: ['Log satırındaki bulguyu okuyun (hangi dosya, süreç veya port).', 'Sonraki taramada tekrar edip etmediğine bakın; tek seferlik bulgular genellikle zamanlama kaynaklıdır.', 'Tekrarlayan veya çekirdek düzeyindeki bulgularda sistemi çevrimdışı araçlarla inceleyin.'],
    },
  },
  {
    id: 'ports-changed', rules: [533],
    en: {
      title: 'Listening ports changed',
      what: 'Wazuh runs netstat regularly and compares the output. A port was opened or closed since the last run; the alert shows the new list (and the previous one).',
      why: 'Services restarting, deployments, and programs that use random ports (RPC, Docker, some agents) cause most of these. A new, unknown listening port can also be a backdoor.',
      check: ['Compare the two lists in the alert to find the port that changed.', 'Find the process behind it (ss -ltnp or netstat -ano) and decide whether it belongs there.'],
    },
    tr: {
      title: 'Dinlenen portlar değişti',
      what: 'Wazuh düzenli olarak netstat çalıştırır ve çıktıyı karşılaştırır. Son çalıştırmadan bu yana bir port açıldı veya kapandı; alarm yeni listeyi (ve öncekini) gösterir.',
      why: 'Çoğu servis yeniden başlatmalarından, dağıtımlardan ve rastgele port kullanan programlardan (RPC, Docker, bazı ajanlar) kaynaklanır. Yeni ve bilinmeyen bir dinleme portu arka kapı da olabilir.',
      check: ['Değişen portu bulmak için alarmdaki iki listeyi karşılaştırın.', 'Arkasındaki süreci bulun (ss -ltnp veya netstat -ano) ve orada olması gerekip gerekmediğine karar verin.'],
    },
  },
  {
    id: 'disk-full', rules: [531, 1007],
    en: {
      title: 'Disk or partition full',
      what: 'A partition reached 100% usage, or a program logged that the file system is full.',
      why: 'Logs, backups, dumps or a runaway process filling the disk. Not an attack by itself, but a full disk stops services and can stop logging.',
      check: ['Find the partition (df -h) and what is using the space (du).', 'Free space or extend the disk; check that logging still works afterwards.'],
    },
    tr: {
      title: 'Disk veya bölüm dolu',
      what: 'Bir bölüm %100 doluluğa ulaştı ya da bir program dosya sisteminin dolduğunu logladı.',
      why: 'Diski dolduran loglar, yedekler, dump dosyaları veya kontrolden çıkmış bir süreç. Tek başına saldırı değildir, ancak dolu disk servisleri ve loglamayı durdurabilir.',
      check: ['Bölümü (df -h) ve alanı neyin kullandığını (du) bulun.', 'Yer açın veya diski büyütün; ardından loglamanın çalıştığını kontrol edin.'],
    },
  },
  {
    id: 'agent-down', rules: [504, 505, 506],
    en: {
      title: 'Wazuh agent disconnected, stopped or removed',
      what: 'The manager lost contact with an agent, the agent service was stopped, or the agent was removed. From that moment the system is not monitored.',
      why: 'Reboots, patching, network problems and decommissioned servers are the usual reasons. An attacker stopping the agent to work unseen looks exactly the same.',
      check: ['Check whether the server is up and whether a reboot or maintenance was planned.', 'If the server is up but the agent is stopped, find out who stopped it.'],
    },
    tr: {
      title: 'Wazuh agent bağlantısı kesildi, durdu veya kaldırıldı',
      what: 'Yönetici bir agent ile bağlantıyı kaybetti, agent servisi durduruldu ya da agent kaldırıldı. O andan itibaren sistem izlenmiyor.',
      why: 'Olağan nedenler yeniden başlatma, yama, ağ sorunları ve kullanımdan kaldırılan sunuculardır. Görünmeden çalışmak için agent\'ı durduran bir saldırgan da tam olarak böyle görünür.',
      check: ['Sunucunun ayakta olup olmadığını ve planlı bir yeniden başlatma ya da bakım olup olmadığını kontrol edin.', 'Sunucu ayakta ama agent durmuşsa kimin durdurduğunu bulun.'],
    },
  },
  {
    id: 'agent-info', rules: [501, 502, 503],
    en: {
      title: 'Wazuh agent or server started',
      what: 'A new agent connected for the first time, an agent service started, or the Wazuh server itself started.',
      why: 'Normal after installs, reboots and updates.',
      check: ['Only check if you did not expect a new agent or a restart.'],
    },
    tr: {
      title: 'Wazuh agent veya sunucu başladı',
      what: 'Yeni bir agent ilk kez bağlandı, bir agent servisi başladı ya da Wazuh sunucusunun kendisi başladı.',
      why: 'Kurulum, yeniden başlatma ve güncellemelerden sonra olağandır.',
      check: ['Yalnızca yeni bir agent ya da yeniden başlatma beklemiyorsanız kontrol edin.'],
    },
  },
  {
    id: 'agent-queue', rules: [202, 203, 204],
    en: {
      title: 'Agent event queue filling up',
      what: 'An agent is producing events faster than it is allowed to send them. When the queue is full or flooded, events are dropped.',
      why: 'A very noisy log file, a debug log left on, a loop writing the same error, or too broad file-integrity/audit settings.',
      check: ['Find which log or module on that agent is producing the volume.', 'Fix the noisy source or narrow the agent configuration; do not just raise the limit.'],
    },
    tr: {
      title: 'Agent olay kuyruğu doluyor',
      what: 'Bir agent, göndermesine izin verilenden daha hızlı olay üretiyor. Kuyruk dolduğunda veya taştığında olaylar atılır.',
      why: 'Çok gürültülü bir log dosyası, açık bırakılmış debug logu, aynı hatayı yazan bir döngü ya da çok geniş dosya bütünlüğü/audit ayarları.',
      check: ['O agent üzerinde hangi logun veya modülün bu hacmi ürettiğini bulun.', 'Gürültülü kaynağı düzeltin ya da agent yapılandırmasını daraltın; yalnızca sınırı yükseltmeyin.'],
    },
  },
  {
    id: 'logs-cleared', rules: [592, 593, 60117],
    en: {
      title: 'Log cleared or log file got smaller',
      what: 'A Windows event log was cleared, or a monitored log file suddenly became smaller than before.',
      why: 'Sometimes an administrator cleaning up, or a log rotation Wazuh did not recognise. Clearing logs is also a standard step for an attacker hiding their tracks, so it always needs an explanation.',
      check: ['Find who cleared the log (Windows event 1102/104 names the account).', 'Check what happened on the system just before.'],
    },
    tr: {
      title: 'Log temizlendi veya log dosyası küçüldü',
      what: 'Bir Windows olay günlüğü temizlendi ya da izlenen bir log dosyası aniden öncekinden küçük hale geldi.',
      why: 'Bazen temizlik yapan bir yönetici ya da Wazuh\'un tanımadığı bir log döndürmedir. Logları temizlemek izini gizleyen saldırganın da standart adımıdır; bu yüzden her zaman açıklanmalıdır.',
      check: ['Logu kimin temizlediğini bulun (Windows 1102/104 olayı hesabı belirtir).', 'Hemen öncesinde sistemde ne olduğuna bakın.'],
    },
  },
  {
    id: 'active-response', rules: [601, 602, 603, 604, 605, 606, 607, 651, 652, 657],
    en: {
      title: 'Active response ran (address blocked or unblocked)',
      what: 'Wazuh\'s active response executed a script on an agent, typically blocking an attacking IP address in the firewall, or removing the block after the timeout.',
      why: 'This is Wazuh reacting to another alert (usually brute force). It is information, not a new problem.',
      check: ['Check that the blocked address is not one of your own (office, VPN, monitoring).'],
    },
    tr: {
      title: 'Active response çalıştı (adres engellendi veya engel kaldırıldı)',
      what: 'Wazuh active response bir agent üzerinde script çalıştırdı; genellikle saldıran IP adresini güvenlik duvarında engeller ya da süre dolunca engeli kaldırır.',
      why: 'Bu, Wazuh\'un başka bir alarma (çoğunlukla kaba kuvvet) verdiği tepkidir. Bilgi amaçlıdır, yeni bir sorun değildir.',
      check: ['Engellenen adresin kendi adreslerinizden biri (ofis, VPN, izleme) olmadığını kontrol edin.'],
    },
  },
  {
    id: 'syslog-errors', rules: [1002, 1003, 1004, 1005, 1006, 1008],
    en: {
      title: 'Generic system error in the logs',
      what: 'A log line matched a generic pattern such as "error", "failed", "denied" or "segfault" (rule 1002), a syslog message was unusually large, syslog restarted, or a process was killed.',
      why: 'Rule 1002 is the most common noise in Wazuh: it matches any log line with those words and no better rule. It is rarely a security event.',
      check: ['Read the log line; it tells you which program complained.', 'If the same harmless line keeps coming, write a level 0 rule for it.'],
    },
    tr: {
      title: 'Loglarda genel sistem hatası',
      what: 'Bir log satırı "error", "failed", "denied" veya "segfault" gibi genel bir kalıpla eşleşti (kural 1002), bir syslog mesajı olağandışı büyüktü, syslog yeniden başladı ya da bir süreç sonlandırıldı.',
      why: 'Kural 1002 Wazuh\'taki en yaygın gürültüdür: bu kelimeleri içeren ve daha iyi kuralı olmayan her log satırıyla eşleşir. Nadiren bir güvenlik olayıdır.',
      check: ['Log satırını okuyun; hangi programın şikâyet ettiğini söyler.', 'Aynı zararsız satır sürekli geliyorsa onun için seviye 0 bir kural yazın.'],
    },
  },
  {
    id: 'promiscuous', rules: [5104, 80710],
    en: {
      title: 'Network interface in promiscuous mode',
      what: 'A network interface started capturing all traffic on its segment, not only its own.',
      why: 'tcpdump, Wireshark, Docker bridges, virtual switches and IDS sensors do this legitimately. On a normal server with none of those it can be a sniffer.',
      check: ['Check for a packet capture, container or virtualisation activity at that time.', 'If none, find the process that opened the interface.'],
    },
    tr: {
      title: 'Ağ arayüzü promiscuous modda',
      what: 'Bir ağ arayüzü yalnızca kendi trafiğini değil, segmentindeki tüm trafiği yakalamaya başladı.',
      why: 'tcpdump, Wireshark, Docker köprüleri, sanal anahtarlar ve IDS sensörleri bunu meşru olarak yapar. Bunların hiçbiri olmayan normal bir sunucuda dinleme (sniffer) olabilir.',
      check: ['O saatte paket yakalama, konteyner veya sanallaştırma etkinliği olup olmadığına bakın.', 'Yoksa arayüzü açan süreci bulun.'],
    },
  },
  {
    id: 'out-of-memory', rules: [5108],
    en: {
      title: 'System ran out of memory (OOM killer)',
      what: 'The Linux kernel ran out of memory and killed a process to recover.',
      why: 'A memory leak, an undersized server or a sudden load peak. An availability problem, not an attack, though the killed process may be an important service.',
      check: ['See which process was killed (log line) and whether the service came back.', 'Look at memory usage over time before it happened.'],
    },
    tr: {
      title: 'Sistemde bellek tükendi (OOM killer)',
      what: 'Linux çekirdeğinde bellek tükendi ve toparlanmak için bir süreci sonlandırdı.',
      why: 'Bellek sızıntısı, yetersiz boyutlandırılmış sunucu ya da ani yük artışı. Saldırı değil, erişilebilirlik sorunudur; ancak sonlandırılan süreç önemli bir servis olabilir.',
      check: ['Hangi sürecin sonlandırıldığına (log satırı) ve servisin geri gelip gelmediğine bakın.', 'Olaydan önceki bellek kullanımını inceleyin.'],
    },
  },
  {
    id: 'shutdown', rules: [5113, 60116, 60136],
    en: {
      title: 'System shutting down or starting',
      what: 'The operating system logged a shutdown, restart or start.',
      why: 'Patching and planned maintenance. An unplanned restart of a production server should be explained.',
      check: ['Match it to a maintenance window; otherwise find who or what restarted the system.'],
    },
    tr: {
      title: 'Sistem kapanıyor veya başlıyor',
      what: 'İşletim sistemi kapanma, yeniden başlatma veya açılış logladı.',
      why: 'Yama ve planlı bakım. Üretim sunucusunun plansız yeniden başlaması açıklanmalıdır.',
      check: ['Bakım penceresiyle eşleştirin; değilse sistemi kimin veya neyin yeniden başlattığını bulun.'],
    },
  },
  {
    id: 'kernel-module', rules: [5132, 5133],
    en: {
      title: 'Unsigned or untrusted kernel module loaded',
      what: 'The Linux kernel loaded a module that is not signed, or signed by a key it does not trust.',
      why: 'Third-party drivers (NVIDIA, VirtualBox, ZFS, some security agents) are the usual cause. A kernel module is also how kernel rootkits are installed.',
      check: ['Identify the module name in the log line and match it to installed software.', 'An unknown module on a server needs investigation.'],
    },
    tr: {
      title: 'İmzasız veya güvenilmeyen çekirdek modülü yüklendi',
      what: 'Linux çekirdeği imzalanmamış ya da güvenmediği bir anahtarla imzalanmış bir modül yükledi.',
      why: 'Genellikle üçüncü taraf sürücülerdir (NVIDIA, VirtualBox, ZFS, bazı güvenlik ajanları). Çekirdek rootkit\'leri de çekirdek modülü olarak kurulur.',
      check: ['Log satırındaki modül adını belirleyin ve kurulu yazılımla eşleştirin.', 'Sunucudaki bilinmeyen bir modül incelenmelidir.'],
    },
  },
  {
    id: 'service-failed', rules: [40703, 40704, 3333, 50120, 50180, 50580, 30104, 61107],
    en: {
      title: 'Service failed or stopped',
      what: 'A service exited with an error, failed to start, stopped, or logged many errors in a short time.',
      why: 'Configuration mistakes, a missing dependency, a full disk, out of memory, or a restart during deployment. Operational rather than security, unless a security service was stopped on purpose.',
      check: ['Check the service status and its recent log (systemctl status / journalctl -u, or the Windows System log).', 'See whether it restarted on its own.'],
    },
    tr: {
      title: 'Servis hata verdi veya durdu',
      what: 'Bir servis hatayla sonlandı, başlatılamadı, durdu ya da kısa sürede çok sayıda hata logladı.',
      why: 'Yapılandırma hatası, eksik bağımlılık, dolu disk, bellek yetersizliği ya da dağıtım sırasında yeniden başlatma. Bir güvenlik servisi bilerek durdurulmadıysa güvenlikten çok operasyonel bir konudur.',
      check: ['Servis durumuna ve son loglarına bakın (systemctl status / journalctl -u ya da Windows System günlüğü).', 'Kendiliğinden yeniden başlayıp başlamadığını kontrol edin.'],
    },
  },
  // ------------------------------------------------------------ web
  {
    id: 'web-attack-success', rules: [31106, 31168, 31169],
    en: {
      title: 'Web attack that the server answered with success',
      what: 'A request that looks like an attack (injection, path traversal, Shellshock) got a successful response (HTTP 200) instead of an error.',
      why: 'Often the application simply ignores the strange parameter and returns the normal page. It can also mean the attack worked, so this is the web alert to look at first.',
      check: ['Open the full request in the web log: which URL and parameter, and how large was the response?', 'Test whether that URL is really vulnerable; check for new files in the web root.', 'Block the source if it is clearly attacking.'],
    },
    tr: {
      title: 'Sunucunun başarıyla yanıtladığı web saldırısı',
      what: 'Saldırıya benzeyen bir istek (injection, dizin aşımı, Shellshock) hata yerine başarılı yanıt (HTTP 200) aldı.',
      why: 'Çoğu zaman uygulama tuhaf parametreyi yok sayar ve normal sayfayı döner. Saldırının işe yaradığı anlamına da gelebilir; bu yüzden ilk bakılacak web alarmı budur.',
      check: ['Web logunda isteğin tamamını açın: hangi URL ve parametre, yanıt ne kadar büyüktü?', 'O URL\'nin gerçekten zafiyetli olup olmadığını test edin; web kök dizininde yeni dosya olup olmadığına bakın.', 'Kaynak açıkça saldırıyorsa engelleyin.'],
    },
  },
  {
    id: 'web-attack', rules: [31103, 31104, 31105, 31109, 31110, 31152, 31153, 31154, 31164, 31165, 31166, 31508, 31512, 31516, 31501, 87303],
    en: {
      title: 'Web attack attempt (SQL injection, XSS, known exploit)',
      what: 'A request in the web server log contains a typical attack pattern: SQL keywords, script tags, ../ sequences, a known exploit URL or a known malicious user agent.',
      why: 'Automated scanners try these against every public site every day; most get a 404 or 403. Your own vulnerability scanner or a penetration test looks the same.',
      check: ['Check the response code in the log line: 4xx means it was rejected, 200 needs a closer look.', 'See whether one source is sending many of them, and block it at the WAF or firewall.'],
    },
    tr: {
      title: 'Web saldırı denemesi (SQL injection, XSS, bilinen exploit)',
      what: 'Web sunucusu logundaki bir istek tipik bir saldırı kalıbı içeriyor: SQL anahtar kelimeleri, script etiketleri, ../ dizileri, bilinen bir exploit URL\'si ya da bilinen zararlı bir user agent.',
      why: 'Otomatik tarayıcılar bunları her gün internete açık her siteye dener; çoğu 404 veya 403 alır. Kendi zafiyet tarayıcınız ya da sızma testi de aynı görünür.',
      check: ['Log satırındaki yanıt koduna bakın: 4xx reddedildiğini gösterir, 200 daha yakından incelenmelidir.', 'Tek bir kaynağın çok sayıda gönderip göndermediğine bakın ve WAF ya da güvenlik duvarında engelleyin.'],
    },
  },
  {
    id: 'web-scan', rules: [31151, 31161, 31163, 31533, 30316, 31115, 31320, 30105, 30306],
    en: {
      title: 'Web scan (many errors or requests from one source)',
      what: 'One source produced many 4xx/5xx responses or requests in a short time, asked for forbidden paths, or sent an abnormally long URL.',
      why: 'Directory and vulnerability scanners (dirb, nikto, bots looking for /wp-login.php or /.env). Sometimes a broken client, a crawler or a monitoring check.',
      check: ['Look at a few of the requested URLs to see what the source was looking for.', 'Make sure nothing sensitive answered with 200; block or rate-limit the source.'],
    },
    tr: {
      title: 'Web taraması (tek kaynaktan çok sayıda hata veya istek)',
      what: 'Tek bir kaynak kısa sürede çok sayıda 4xx/5xx yanıtı veya istek üretti, yasak yolları istedi ya da olağandışı uzun bir URL gönderdi.',
      why: 'Dizin ve zafiyet tarayıcıları (dirb, nikto, /wp-login.php veya /.env arayan botlar). Bazen bozuk bir istemci, arama motoru botu ya da izleme kontrolüdür.',
      check: ['Kaynağın ne aradığını görmek için istenen URL\'lerden birkaçına bakın.', 'Hassas bir şeyin 200 ile yanıt vermediğinden emin olun; kaynağı engelleyin veya hız sınırı uygulayın.'],
    },
  },
  {
    id: 'web-errors', rules: [31101, 31120, 31121, 31122, 31123, 31162, 31301, 31302, 31303],
    en: {
      title: 'Web server error response (4xx / 5xx)',
      what: 'The web server answered a request with a client error (400–499) or a server error (500–599), or wrote an error to its own log.',
      why: 'Broken links, missing favicons, bots asking for pages that do not exist, and application bugs. Rule 31101 is one of the noisiest rules on any web server.',
      check: ['Single 4xx: ignore. Many from one source: see the web scan alert.', '5xx: an application or backend problem; tell the application owner if it continues.'],
    },
    tr: {
      title: 'Web sunucusu hata yanıtı (4xx / 5xx)',
      what: 'Web sunucusu bir isteğe istemci hatası (400–499) veya sunucu hatası (500–599) ile yanıt verdi ya da kendi loguna hata yazdı.',
      why: 'Kırık bağlantılar, eksik favicon, olmayan sayfaları isteyen botlar ve uygulama hataları. Kural 31101 her web sunucusundaki en gürültülü kurallardan biridir.',
      check: ['Tek bir 4xx: yok sayın. Tek kaynaktan çok sayıda ise web taraması alarmına bakın.', '5xx: uygulama veya arka uç sorunudur; devam ederse uygulama sahibine bildirin.'],
    },
  },
  // ------------------------------------------------------------ Windows logons and accounts
  {
    id: 'win-bruteforce', rules: [60204, 60115, 60130],
    en: {
      title: 'Multiple Windows logon failures or account locked out',
      what: 'Many logon failures (event 4625) happened in a short time, or an account was locked out after too many wrong passwords (event 4740).',
      why: 'Most often a user with an old password saved somewhere: a phone mail client, a mapped drive, a service or scheduled task after a password change. From outside (RDP, VPN, OWA) it is password guessing or spraying.',
      check: ['Look at the account, the source workstation or IP and the logon type in the event.', 'Many different accounts from one source means password spraying: block the source.', 'One account from an internal machine: find the saved old password on that machine.'],
    },
    tr: {
      title: 'Çok sayıda Windows oturum hatası veya hesap kilitlendi',
      what: 'Kısa sürede çok sayıda oturum açma hatası (olay 4625) oluştu ya da bir hesap çok fazla yanlış parola nedeniyle kilitlendi (olay 4740).',
      why: 'Çoğunlukla bir yerde eski parolası kayıtlı kalan kullanıcıdır: telefondaki e-posta istemcisi, bağlı ağ sürücüsü, parola değişikliğinden sonra bir servis veya zamanlanmış görev. Dışarıdan (RDP, VPN, OWA) geliyorsa parola tahmini veya spraying\'dir.',
      check: ['Olaydaki hesaba, kaynak iş istasyonuna veya IP\'ye ve oturum türüne bakın.', 'Tek kaynaktan çok sayıda farklı hesap parola spraying demektir: kaynağı engelleyin.', 'İç ağdaki bir makineden tek hesap ise: o makinede kayıtlı eski parolayı bulun.'],
    },
  },
  {
    id: 'win-logon-failed', rules: [60122, 60105, 60104, 60131, 60123, 60124, 60125, 60126, 60127, 60128, 60129, 60107],
    en: {
      title: 'Windows logon failure',
      what: 'A Windows logon failed (event 4625 or 4776/4771 on a domain controller). The rule name gives the reason: unknown user or bad password, account disabled, expired or locked, or logon not allowed at this time or computer.',
      why: 'Mistyped and expired passwords, and services or devices still using an old one. Attempts on disabled or expired accounts can be someone trying the account of a former employee.',
      check: ['Check the account name, the source and the logon type (3 = network, 10 = RDP).', 'Repeated failures from one source: treat as brute force.'],
    },
    tr: {
      title: 'Windows oturum açma hatası',
      what: 'Bir Windows oturumu açılamadı (olay 4625 ya da etki alanı denetleyicisinde 4776/4771). Kural adı nedeni verir: bilinmeyen kullanıcı veya yanlış parola, hesap devre dışı, süresi dolmuş veya kilitli, ya da bu saatte/bilgisayarda oturuma izin yok.',
      why: 'Yanlış yazılmış ve süresi dolmuş parolalar ile hâlâ eski parolayı kullanan servisler veya cihazlar. Devre dışı ya da süresi dolmuş hesaplardaki denemeler, eski bir çalışanın hesabını deneyen biri olabilir.',
      check: ['Hesap adına, kaynağa ve oturum türüne bakın (3 = ağ, 10 = RDP).', 'Tek kaynaktan tekrarlayan hatalar: kaba kuvvet olarak değerlendirin.'],
    },
  },
  {
    id: 'win-pass-the-hash', rules: [92652, 92657, 92656],
    en: {
      title: 'Remote Windows logon that may be pass-the-hash or tunnelled RDP',
      what: 'A successful network logon used NTLM in a way that matches pass-the-hash, or an RDP logon came from the loopback address, which happens when RDP is tunnelled through another tool.',
      why: 'The NTLM rules fire for a lot of normal activity: file shares, older applications and anything that connects by IP address instead of name. The loopback RDP rule is rare and much more suspicious.',
      check: ['Look at the account, the source workstation and whether that account normally connects from there.', 'A privileged account from an unusual workstation should be confirmed with its owner.', 'RDP from loopback: look for tunnelling tools (plink, chisel, ngrok) on the system.'],
    },
    tr: {
      title: 'Pass-the-hash veya tünellenmiş RDP olabilecek uzak Windows oturumu',
      what: 'Başarılı bir ağ oturumu NTLM\'i pass-the-hash ile uyuşan biçimde kullandı ya da bir RDP oturumu loopback adresinden geldi; bu, RDP başka bir araçla tünellendiğinde olur.',
      why: 'NTLM kuralları birçok normal etkinlikte tetiklenir: dosya paylaşımları, eski uygulamalar ve ad yerine IP adresiyle bağlanan her şey. Loopback RDP kuralı nadirdir ve çok daha şüphelidir.',
      check: ['Hesaba, kaynak iş istasyonuna ve o hesabın normalde oradan bağlanıp bağlanmadığına bakın.', 'Alışılmadık bir iş istasyonundan gelen yetkili hesap sahibiyle doğrulanmalıdır.', 'Loopback\'ten RDP: sistemde tünelleme araçlarını (plink, chisel, ngrok) arayın.'],
    },
  },
  {
    id: 'win-logon-success', rules: [60106, 60118, 60119, 60108, 60137, 92653],
    en: {
      title: 'Windows logon, logoff or RDP session',
      what: 'A user logged on or off, reconnected a session, logged on to this system for the first time, or connected with Remote Desktop.',
      why: 'Normal activity and very high volume on domain controllers and file servers. Interesting only for unusual accounts, sources or hours.',
      check: ['Check the account, the source address and the time against what is normal.'],
    },
    tr: {
      title: 'Windows oturum açma, kapatma veya RDP oturumu',
      what: 'Bir kullanıcı oturum açtı veya kapattı, oturuma yeniden bağlandı, bu sisteme ilk kez giriş yaptı ya da Uzak Masaüstü ile bağlandı.',
      why: 'Olağan etkinliktir; etki alanı denetleyicilerinde ve dosya sunucularında hacmi çok yüksektir. Yalnızca alışılmadık hesap, kaynak veya saatlerde ilgi çekicidir.',
      check: ['Hesabı, kaynak adresi ve saati normal olanla karşılaştırın.'],
    },
  },
  {
    id: 'win-admin-group', rules: [60154, 60179, 18242],
    en: {
      title: 'Administrators or Remote Desktop Users group changed',
      what: 'A member was added to or removed from a privileged Windows group (Administrators, Remote Desktop Users).',
      why: 'IT granting access on request. It is also one of the first things an attacker does after getting in, so every change should match a request.',
      check: ['See who was added and by which account (event 4732/4728).', 'Confirm the request; remove the member if nobody asked for it.'],
    },
    tr: {
      title: 'Administrators veya Remote Desktop Users grubu değişti',
      what: 'Yetkili bir Windows grubuna (Administrators, Remote Desktop Users) üye eklendi ya da gruptan çıkarıldı.',
      why: 'BT\'nin talep üzerine yetki vermesi. Aynı zamanda saldırganın içeri girdikten sonra yaptığı ilk işlerden biridir; her değişiklik bir taleple eşleşmelidir.',
      check: ['Kimin eklendiğine ve hangi hesabın eklediğine bakın (olay 4732/4728).', 'Talebi doğrulayın; kimse istemediyse üyeyi çıkarın.'],
    },
  },
  {
    id: 'win-account-change', rules: [60109, 60110, 60111, 60121, 60133, 60113, 60134, 60135, 60138, 60139, 60140, 60141, 60142, 60144, 60160, 60170],
    en: {
      title: 'Windows user, computer or group account changed',
      what: 'An account was created, enabled, changed, disabled, deleted or unlocked, or a group was created, deleted or had members added or removed.',
      why: 'Daily help desk and HR work, and automated identity tools. New accounts or group changes outside those processes can be an attacker creating access.',
      check: ['Check which account made the change and whether it is the usual admin or tool.', 'For new accounts and privileged groups, confirm the request.'],
    },
    tr: {
      title: 'Windows kullanıcı, bilgisayar veya grup hesabı değişti',
      what: 'Bir hesap oluşturuldu, etkinleştirildi, değiştirildi, devre dışı bırakıldı, silindi veya kilidi açıldı; ya da bir grup oluşturuldu, silindi veya üyeleri değişti.',
      why: 'Günlük yardım masası ve İK işleri ile otomatik kimlik araçları. Bu süreçlerin dışındaki yeni hesaplar veya grup değişiklikleri erişim oluşturan bir saldırgan olabilir.',
      check: ['Değişikliği hangi hesabın yaptığına ve bunun olağan yönetici ya da araç olup olmadığına bakın.', 'Yeni hesaplar ve yetkili gruplar için talebi doğrulayın.'],
    },
  },
  {
    id: 'win-policy-time', rules: [60112, 60132],
    en: {
      title: 'Windows audit policy or system time changed',
      what: 'The audit policy (what Windows logs) was changed, or the system clock was changed.',
      why: 'Group policy refresh and time synchronisation produce these regularly. Turning auditing off or moving the clock is also a way to hide activity.',
      check: ['Audit policy: see what was turned off and by whom.', 'Time: small corrections by the time service are normal; large jumps by a user are not.'],
    },
    tr: {
      title: 'Windows denetim ilkesi veya sistem saati değişti',
      what: 'Denetim ilkesi (Windows\'un neyi logladığı) ya da sistem saati değiştirildi.',
      why: 'Grup ilkesi yenilemesi ve saat eşitleme bunları düzenli olarak üretir. Denetimi kapatmak veya saati kaydırmak etkinliği gizlemenin de bir yoludur.',
      check: ['Denetim ilkesi: neyin kapatıldığına ve kimin kapattığına bakın.', 'Saat: zaman servisinin küçük düzeltmeleri normaldir; bir kullanıcının yaptığı büyük sıçramalar değildir.'],
    },
  },
  // ------------------------------------------------------------ Windows services, tasks, errors, Defender, Sysmon
  {
    id: 'win-service-suspicious', rules: [92650],
    en: {
      title: 'Windows service created from the Windows root path',
      what: 'A new service was installed whose program sits directly in C:\\Windows. Tools that execute commands remotely through admin shares (PsExec, Impacket) leave exactly this trace.',
      why: 'Legitimate remote administration and some deployment tools use PsExec too. Attackers use the same technique to move from one machine to the next.',
      check: ['Look at the service name and binary (random names are a bad sign) and which account created it.', 'Check the logons to this machine just before, and where they came from.'],
    },
    tr: {
      title: 'Windows kök dizininden çalışan servis oluşturuldu',
      what: 'Programı doğrudan C:\\Windows içinde bulunan yeni bir servis kuruldu. Yönetici paylaşımları üzerinden uzaktan komut çalıştıran araçlar (PsExec, Impacket) tam olarak bu izi bırakır.',
      why: 'Meşru uzaktan yönetim ve bazı dağıtım araçları da PsExec kullanır. Saldırganlar aynı tekniği bir makineden diğerine geçmek için kullanır.',
      check: ['Servis adına ve dosyasına (rastgele adlar kötü işarettir) ve hangi hesabın oluşturduğuna bakın.', 'Hemen öncesinde bu makineye yapılan oturumlara ve nereden geldiklerine bakın.'],
    },
  },
  {
    id: 'win-service-task', rules: [61138, 61104, 60228],
    en: {
      title: 'New Windows service, service start type changed, or scheduled task created',
      what: 'A service was installed (event 7045), the start type of a service was changed (event 7040), or a scheduled task was created (event 4698).',
      why: 'Software installs, updates and Windows itself (BITS, Windows Update, Defender change start types all the time). Services and scheduled tasks are also the most common way malware survives a reboot.',
      check: ['Look at the name and the program path: Program Files and System32 with a known vendor is routine; Temp, AppData, ProgramData or a random name is not.', 'Match the time to an installation.'],
    },
    tr: {
      title: 'Yeni Windows servisi, servis başlangıç türü değişikliği veya zamanlanmış görev',
      what: 'Bir servis kuruldu (olay 7045), bir servisin başlangıç türü değişti (olay 7040) ya da zamanlanmış görev oluşturuldu (olay 4698).',
      why: 'Yazılım kurulumları, güncellemeler ve Windows\'un kendisi (BITS, Windows Update, Defender başlangıç türlerini sürekli değiştirir). Servisler ve zamanlanmış görevler aynı zamanda zararlı yazılımın yeniden başlatmadan sonra kalmasının en yaygın yoludur.',
      check: ['Ada ve program yoluna bakın: Program Files ve System32 altında bilinen bir üretici rutindir; Temp, AppData, ProgramData veya rastgele bir ad değildir.', 'Zamanı bir kurulumla eşleştirin.'],
    },
  },
  {
    id: 'win-errors', rules: [60602, 61102, 61103, 61108, 61109, 61110, 60205, 60206],
    en: {
      title: 'Windows application or system error event',
      what: 'Windows wrote an error or critical event to the Application or System log, or many of them in a short time.',
      why: 'Application crashes, failing drivers, DNS timeouts, DCOM and licensing errors. Common and mostly operational; these rules create a lot of volume on Windows fleets.',
      check: ['Read the event message to see which application or component failed.', 'If it is harmless and constant, tune it out by event ID or provider.'],
    },
    tr: {
      title: 'Windows uygulama veya sistem hata olayı',
      what: 'Windows, Application veya System günlüğüne hata ya da kritik olay yazdı; ya da kısa sürede çok sayıda yazdı.',
      why: 'Uygulama çökmeleri, hatalı sürücüler, DNS zaman aşımları, DCOM ve lisans hataları. Yaygındır ve çoğunlukla operasyoneldir; bu kurallar Windows ortamlarında çok hacim oluşturur.',
      check: ['Hangi uygulamanın veya bileşenin hata verdiğini görmek için olay mesajını okuyun.', 'Zararsız ve sürekli ise olay kimliğine veya sağlayıcıya göre hariç tutun.'],
    },
  },
  {
    id: 'defender', rules: [83001, 83002, 62102, 62103, 62104, 62105, 62106, 7703],
    en: {
      title: 'Windows Defender detection or error',
      what: 'Windows Defender detected malware or unwanted software, took action on it, or reported errors or warnings (failed scan, failed update, protection disabled).',
      why: 'Real detections come from downloads, e-mail attachments, USB sticks and cracked software. Error events are often failed signature updates.',
      check: ['Open the event to see the threat name, the file path and whether the action succeeded.', 'If the action failed or the same threat returns, isolate the machine and scan it fully.', 'Errors only: check that Defender is running and up to date.'],
    },
    tr: {
      title: 'Windows Defender tespiti veya hatası',
      what: 'Windows Defender zararlı ya da istenmeyen yazılım tespit etti, işlem yaptı ya da hata/uyarı bildirdi (başarısız tarama, başarısız güncelleme, koruma kapalı).',
      why: 'Gerçek tespitler indirmelerden, e-posta eklerinden, USB belleklerden ve korsan yazılımlardan gelir. Hata olayları çoğunlukla başarısız imza güncellemeleridir.',
      check: ['Tehdit adını, dosya yolunu ve işlemin başarılı olup olmadığını görmek için olayı açın.', 'İşlem başarısızsa ya da aynı tehdit geri geliyorsa makineyi izole edin ve tam tarama yapın.', 'Yalnızca hata ise: Defender\'ın çalıştığını ve güncel olduğunu kontrol edin.'],
    },
  },
  {
    id: 'lsass', rules: [61625, 61627, 184696, 184698],
    en: {
      title: 'Suspicious process activity around lsass.exe',
      what: 'Sysmon reported a suspicious process related to lsass.exe, the Windows process that holds logon credentials in memory.',
      why: 'Credential-dumping tools (Mimikatz, procdump on lsass) trigger this. So do some antivirus, EDR and backup products that inspect lsass.',
      check: ['Identify the process and its parent in the event.', 'Unless it is a known security product, treat it as credential theft: isolate the machine and reset the passwords of accounts logged on to it.'],
    },
    tr: {
      title: 'lsass.exe çevresinde şüpheli süreç etkinliği',
      what: 'Sysmon, oturum kimlik bilgilerini bellekte tutan Windows süreci lsass.exe ile ilgili şüpheli bir süreç bildirdi.',
      why: 'Kimlik bilgisi dökme araçları (Mimikatz, lsass üzerinde procdump) bunu tetikler. lsass\'ı inceleyen bazı antivirüs, EDR ve yedekleme ürünleri de tetikler.',
      check: ['Olaydaki süreci ve üst sürecini belirleyin.', 'Bilinen bir güvenlik ürünü değilse kimlik bilgisi hırsızlığı sayın: makineyi izole edin ve o makinede oturumu olan hesapların parolalarını sıfırlayın.'],
    },
  },
  // ------------------------------------------------------------ vulnerabilities, hardening, malware
  {
    id: 'vulnerability', rules: [23503, 23504, 23505, 23506],
    en: {
      title: 'Vulnerable software found (CVE)',
      what: 'The vulnerability detector matched an installed package against a known CVE. The rule level follows the CVE severity: 23503 low, 23504 medium, 23505 high, 23506 critical.',
      why: 'Every unpatched package produces one alert per CVE, so a new agent, a feed update or one old package (kernel, OpenSSL, a browser) can create hundreds at once. It reports what is installed, not that anyone exploited it.',
      check: ['Group by package: one update usually closes many CVEs.', 'Prioritise critical CVEs on internet-facing systems and those with known exploits.', 'Patch, and the "solved" alert (23502) will follow.'],
    },
    tr: {
      title: 'Zafiyetli yazılım bulundu (CVE)',
      what: 'Zafiyet tespit modülü kurulu bir paketi bilinen bir CVE ile eşleştirdi. Kural seviyesi CVE önem derecesini izler: 23503 düşük, 23504 orta, 23505 yüksek, 23506 kritik.',
      why: 'Yamalanmamış her paket CVE başına bir alarm üretir; yeni bir agent, veri akışı güncellemesi ya da tek bir eski paket (çekirdek, OpenSSL, tarayıcı) bir anda yüzlerce alarm oluşturabilir. Neyin kurulu olduğunu bildirir, istismar edildiğini değil.',
      check: ['Pakete göre gruplayın: tek bir güncelleme genellikle birçok CVE\'yi kapatır.', 'İnternete açık sistemlerdeki kritik CVE\'lere ve bilinen exploit\'i olanlara öncelik verin.', 'Yamayı uygulayın; ardından "çözüldü" alarmı (23502) gelir.'],
    },
  },
  {
    id: 'vulnerability-solved', rules: [23502],
    en: {
      title: 'Vulnerability solved',
      what: 'A CVE that affected a package is no longer present, because the package was updated or the vulnerability feed changed.',
      why: 'The result of patching. Good news.',
      check: ['Nothing to do.'],
    },
    tr: {
      title: 'Zafiyet giderildi',
      what: 'Bir paketi etkileyen CVE artık mevcut değil; paket güncellendi ya da zafiyet veri akışı değişti.',
      why: 'Yamanın sonucudur. İyi haber.',
      check: ['Yapılacak bir şey yok.'],
    },
  },
  {
    id: 'sca', rules: [19003, 19004, 19005, 19007, 19011, 19014, 19008, 19009, 19010, 19012, 19013],
    en: {
      title: 'Security configuration check (SCA / CIS benchmark)',
      what: 'The Security Configuration Assessment compared the system with a hardening policy (usually a CIS benchmark). The alert is either one check (failed, passed, or changed status) or the summary score of a policy.',
      why: 'A default operating system fails many CIS checks, so a new agent produces a burst of these. They describe configuration, not an attack. A check that changes from passed to failed means someone changed a setting.',
      check: ['Open the check in the dashboard (Configuration Assessment) for the rationale and the remediation command.', 'Fix what matters for your environment and document the rest as accepted.', '"Passed to failed": find what changed on the system.'],
    },
    tr: {
      title: 'Güvenlik yapılandırma denetimi (SCA / CIS benchmark)',
      what: 'Security Configuration Assessment sistemi bir sıkılaştırma politikasıyla (genellikle CIS benchmark) karşılaştırdı. Alarm ya tek bir kontroldür (başarısız, başarılı veya durumu değişmiş) ya da bir politikanın özet puanıdır.',
      why: 'Varsayılan bir işletim sistemi birçok CIS kontrolünden geçemez; bu yüzden yeni bir agent bunlardan toplu halde üretir. Saldırıyı değil yapılandırmayı anlatırlar. Başarılıdan başarısıza dönen bir kontrol, birinin bir ayarı değiştirdiğini gösterir.',
      check: ['Gerekçe ve düzeltme komutu için kontrolü panoda (Configuration Assessment) açın.', 'Ortamınız için önemli olanları düzeltin, kalanları kabul edilmiş olarak belgeleyin.', '"Başarılıdan başarısıza": sistemde neyin değiştiğini bulun.'],
    },
  },
  {
    id: 'virustotal-positive', rules: [87105, 52502, 7310, 40113],
    en: {
      title: 'Malware detected (VirusTotal / antivirus)',
      what: 'A file was flagged as malicious: VirusTotal reports that several antivirus engines detect its hash, or the local antivirus (ClamAV, Symantec) found a virus.',
      why: 'One or two engines out of seventy is often a false positive on an installer or admin tool. Many engines agreeing means real malware. The file usually arrived by download, upload to a web application, or e-mail.',
      check: ['Look at the file path and the number of engines; open the VirusTotal link for the family name.', 'Find how the file got there (who, which process, when).', 'Remove or quarantine it, and for real malware check the rest of the system.'],
    },
    tr: {
      title: 'Zararlı yazılım tespit edildi (VirusTotal / antivirüs)',
      what: 'Bir dosya zararlı olarak işaretlendi: VirusTotal birkaç antivirüs motorunun bu hash\'i tespit ettiğini bildiriyor ya da yerel antivirüs (ClamAV, Symantec) virüs buldu.',
      why: 'Yetmiş motordan bir ikisi çoğu zaman bir kurulum dosyası veya yönetim aracındaki yanlış alarmdır. Birçok motorun hemfikir olması gerçek zararlı yazılım demektir. Dosya genellikle indirme, web uygulamasına yükleme ya da e-posta ile gelir.',
      check: ['Dosya yoluna ve motor sayısına bakın; aile adı için VirusTotal bağlantısını açın.', 'Dosyanın oraya nasıl geldiğini bulun (kim, hangi süreç, ne zaman).', 'Silin veya karantinaya alın; gerçek zararlı yazılımda sistemin geri kalanını da kontrol edin.'],
    },
  },
  {
    id: 'virustotal-info', rules: [87101, 87102, 87103, 87104, 52503],
    en: {
      title: 'VirusTotal / antivirus status message',
      what: 'The VirusTotal integration reported a clean file, an unknown file, an API rate limit or a credential error; or the antivirus daemon reported an error.',
      why: 'The free VirusTotal API allows four requests per minute, so busy file-integrity monitoring hits the limit quickly.',
      check: ['Rate limit: narrow which folders trigger VirusTotal lookups, or use a paid key.', 'Credential error: check the API key in the manager configuration.'],
    },
    tr: {
      title: 'VirusTotal / antivirüs durum mesajı',
      what: 'VirusTotal entegrasyonu temiz bir dosya, bilinmeyen bir dosya, API hız sınırı ya da kimlik hatası bildirdi; ya da antivirüs servisi hata bildirdi.',
      why: 'Ücretsiz VirusTotal API dakikada dört isteğe izin verir; yoğun dosya bütünlüğü izlemesi sınıra hızla ulaşır.',
      check: ['Hız sınırı: VirusTotal sorgusunu tetikleyen klasörleri daraltın ya da ücretli anahtar kullanın.', 'Kimlik hatası: yönetici yapılandırmasındaki API anahtarını kontrol edin.'],
    },
  },
  // ------------------------------------------------------------ network, audit, containers, mail
  {
    id: 'ids', rules: [86601],
    en: {
      title: 'Suricata IDS alert',
      what: 'The Suricata network IDS matched a signature on network traffic. The signature name in the alert says what it saw.',
      why: 'Signature quality varies a lot: policy and info signatures fire on normal traffic, exploit and malware signatures are more meaningful.',
      check: ['Read the signature name, category and severity, and the source and destination.', 'Look the signature ID up if the name is not clear; check whether the destination is actually vulnerable to it.'],
    },
    tr: {
      title: 'Suricata IDS alarmı',
      what: 'Suricata ağ IDS\'i ağ trafiğinde bir imzayla eşleşme buldu. Alarmdaki imza adı ne gördüğünü söyler.',
      why: 'İmza kalitesi çok değişkendir: policy ve info imzaları normal trafikte tetiklenir, exploit ve malware imzaları daha anlamlıdır.',
      check: ['İmza adını, kategorisini ve önem derecesini, kaynak ve hedefi okuyun.', 'Ad açık değilse imza kimliğini araştırın; hedefin buna gerçekten açık olup olmadığını kontrol edin.'],
    },
  },
  {
    id: 'firewall-drops', rules: [4101, 4151],
    en: {
      title: 'Firewall drop events',
      what: 'The firewall blocked a connection, or blocked many connections from the same source in a short time.',
      why: 'The firewall doing its job against internet scanning. Many drops from an internal source point to a misconfigured application or an infected machine scanning the network.',
      check: ['External source: no action unless it also appears in other alerts.', 'Internal source: find the machine and what it is trying to reach.'],
    },
    tr: {
      title: 'Güvenlik duvarı engelleme olayları',
      what: 'Güvenlik duvarı bir bağlantıyı engelledi ya da aynı kaynaktan kısa sürede çok sayıda bağlantıyı engelledi.',
      why: 'İnternet taramalarına karşı işini yapan güvenlik duvarı. İç kaynaktan çok sayıda engelleme yanlış yapılandırılmış bir uygulamaya ya da ağı tarayan enfekte bir makineye işaret eder.',
      check: ['Dış kaynak: başka alarmlarda da görünmüyorsa işlem gerekmez.', 'İç kaynak: makineyi ve nereye ulaşmaya çalıştığını bulun.'],
    },
  },
  {
    id: 'auditd', rules: [80792, 80790, 80791, 80784, 80730, 80731, 80711, 80712],
    en: {
      title: 'Linux audit (auditd) event',
      what: 'The Linux audit system logged an event that one of your audit rules asks for: a command was executed, a watched file was read, created or deleted, SELinux made or changed a decision, or a program ended abnormally.',
      why: 'These follow your own audit rules, so volume depends on how broad they are. SELinux switching to permissive or off is the one that should always be explained.',
      check: ['Read the command or file and the user (auid is the original login user, even after sudo).', 'SELinux mode change: find who did it and why.'],
    },
    tr: {
      title: 'Linux audit (auditd) olayı',
      what: 'Linux audit sistemi, audit kurallarınızdan birinin istediği bir olayı logladı: bir komut çalıştırıldı, izlenen bir dosya okundu, oluşturuldu veya silindi, SELinux bir karar verdi ya da modu değişti, veya bir program olağandışı sonlandı.',
      why: 'Bunlar kendi audit kurallarınızı izler; hacim kuralların genişliğine bağlıdır. SELinux\'un permissive veya kapalı moda geçmesi her zaman açıklanması gereken olaydır.',
      check: ['Komutu veya dosyayı ve kullanıcıyı okuyun (auid, sudo sonrasında bile ilk oturum açan kullanıcıdır).', 'SELinux mod değişikliği: kimin neden yaptığını bulun.'],
    },
  },
  {
    id: 'docker-shell', rules: [87908, 87907, 87924],
    en: {
      title: 'Command or shell started inside a Docker container',
      what: 'Someone ran docker exec: a command or an interactive shell was started inside a running container, or a container received an unusual action.',
      why: 'Developers and operators debugging, health checks, and CI jobs. In production, an interactive shell in a container should be rare.',
      check: ['See which container and which command.', 'On production hosts, find who ran it.'],
    },
    tr: {
      title: 'Docker konteyneri içinde komut veya shell başlatıldı',
      what: 'Biri docker exec çalıştırdı: çalışan bir konteynerin içinde komut ya da etkileşimli shell başlatıldı, veya konteyner alışılmadık bir işlem aldı.',
      why: 'Hata ayıklayan geliştiriciler ve operatörler, sağlık kontrolleri ve CI işleri. Üretimde konteyner içinde etkileşimli shell nadir olmalıdır.',
      check: ['Hangi konteyner ve hangi komut olduğuna bakın.', 'Üretim sunucularında kimin çalıştırdığını bulun.'],
    },
  },
  {
    id: 'docker-lifecycle', rules: [87901, 87902, 87903, 87904, 87905, 87906, 87909, 87928, 87929, 87930, 87931, 87932, 87933],
    en: {
      title: 'Docker container, network or image event',
      what: 'A container was created, started, stopped, restarted or destroyed, a Docker network changed, or an image was pulled or loaded.',
      why: 'Normal on any Docker host, and very frequent with deployments, auto-restart and orchestration.',
      check: ['Only worth a look for unknown images or containers on a production host.'],
    },
    tr: {
      title: 'Docker konteyner, ağ veya imaj olayı',
      what: 'Bir konteyner oluşturuldu, başlatıldı, durduruldu, yeniden başlatıldı veya silindi; bir Docker ağı değişti ya da bir imaj çekildi veya yüklendi.',
      why: 'Her Docker sunucusunda olağandır; dağıtımlar, otomatik yeniden başlatma ve orkestrasyonla çok sık görülür.',
      check: ['Yalnızca üretim sunucusundaki bilinmeyen imaj veya konteynerler için bakmaya değer.'],
    },
  },
  {
    id: 'mail-abuse', rules: [3301, 3302, 3303, 3306, 3351, 3352, 3353, 3354, 3355, 3356],
    en: {
      title: 'Mail server: relay or spam attempt rejected',
      what: 'Postfix rejected mail: someone tried to use the server as an open relay, the sender domain does not exist, the client is on a blocklist, or one source made many such attempts.',
      why: 'Spammers probe every mail server on the internet. The rejections show the server is refusing them.',
      check: ['Normal in small numbers. For a heavy source, block it at the firewall.', 'Make sure the server really is not an open relay.'],
    },
    tr: {
      title: 'Posta sunucusu: relay veya spam denemesi reddedildi',
      what: 'Postfix e-postayı reddetti: biri sunucuyu açık relay olarak kullanmayı denedi, gönderen alan adı yok, istemci kara listede ya da tek kaynak bu tür çok sayıda deneme yaptı.',
      why: 'Spam gönderenler internetteki her posta sunucusunu yoklar. Retler sunucunun onları geri çevirdiğini gösterir.',
      check: ['Az sayıda ise olağandır. Yoğun bir kaynağı güvenlik duvarında engelleyin.', 'Sunucunun gerçekten açık relay olmadığından emin olun.'],
    },
  },
  {
    id: 'db-auth-failed', rules: [50106],
    en: {
      title: 'Database login failed (MySQL)',
      what: 'A connection to MySQL was refused because of a wrong user or password.',
      why: 'An application with outdated credentials after a password change, or password guessing if the database port is reachable from outside.',
      check: ['Check the source host and user in the log line.', 'The database port should not be open to the internet.'],
    },
    tr: {
      title: 'Veritabanı oturumu başarısız (MySQL)',
      what: 'MySQL bağlantısı yanlış kullanıcı veya parola nedeniyle reddedildi.',
      why: 'Parola değişikliğinden sonra eski kimlik bilgisiyle çalışan bir uygulama ya da veritabanı portu dışarıdan erişilebilirse parola tahmini.',
      check: ['Log satırındaki kaynak sunucuya ve kullanıcıya bakın.', 'Veritabanı portu internete açık olmamalıdır.'],
    },
  },
  {
    id: 'usb', rules: [81101, 81102],
    en: {
      title: 'USB storage device connected or removed',
      what: 'A USB storage device was plugged into or removed from the system.',
      why: 'Normal on workstations where USB is allowed. On servers, or where USB storage is forbidden by policy, it is a data-leak and malware risk.',
      check: ['Check whether USB storage is allowed on this system and who was working on it.'],
    },
    tr: {
      title: 'USB depolama aygıtı takıldı veya çıkarıldı',
      what: 'Sisteme bir USB depolama aygıtı takıldı ya da çıkarıldı.',
      why: 'USB\'ye izin verilen iş istasyonlarında olağandır. Sunucularda ya da USB depolamanın politika gereği yasak olduğu yerlerde veri sızıntısı ve zararlı yazılım riskidir.',
      check: ['Bu sistemde USB depolamaya izin verilip verilmediğini ve başında kimin çalıştığını kontrol edin.'],
    },
  },
  {
    id: 'arp-change', rules: [7202, 7204],
    en: {
      title: 'IP-to-MAC address mapping changed (arpwatch)',
      what: 'Arpwatch saw an IP address move to a different MAC address, or flip back and forth between two.',
      why: 'Failover clusters, virtual machines moving, replaced hardware and DHCP reuse. Flip-flopping can also be ARP spoofing by a machine intercepting traffic.',
      check: ['Identify both MAC addresses; a known cluster or VM pair explains it.', 'An unknown MAC claiming the gateway address needs immediate attention.'],
    },
    tr: {
      title: 'IP–MAC adres eşlemesi değişti (arpwatch)',
      what: 'Arpwatch bir IP adresinin farklı bir MAC adresine geçtiğini ya da iki MAC arasında gidip geldiğini gördü.',
      why: 'Yedekli kümeler, taşınan sanal makineler, değiştirilen donanım ve DHCP yeniden kullanımı. Gidip gelme, trafiği araya giren bir makinenin ARP spoofing\'i de olabilir.',
      check: ['İki MAC adresini de belirleyin; bilinen bir küme ya da sanal makine çifti durumu açıklar.', 'Ağ geçidi adresini sahiplenen bilinmeyen bir MAC hemen incelenmelidir.'],
    },
  },

  // ============================================================ fallbacks by rule group
  // Used when the rule ID is not listed above (other products, your own rules).
  {
    id: 'group-auth-failures', groups: ['authentication_failures', 'win_authentication_failures'],
    en: {
      title: 'Multiple authentication failures',
      what: 'Many failed logins to this service in a short time.',
      why: 'Password guessing from outside, or a service or device retrying with an old password from inside.',
      check: ['Check whether a login from the same source succeeded.', 'Block external sources; fix the stale credential for internal ones.'],
    },
    tr: {
      title: 'Çok sayıda kimlik doğrulama hatası',
      what: 'Bu servise kısa sürede çok sayıda başarısız oturum açma denemesi yapıldı.',
      why: 'Dışarıdan parola tahmini ya da içeriden eski parolayla tekrar deneyen bir servis veya cihaz.',
      check: ['Aynı kaynaktan başarılı bir oturum olup olmadığını kontrol edin.', 'Dış kaynakları engelleyin; iç kaynaklarda eski kimlik bilgisini düzeltin.'],
    },
  },
  {
    id: 'group-auth-failed', groups: ['authentication_failed', 'invalid_login', 'win_authentication_failed', 'login_denied'],
    en: {
      title: 'Failed login',
      what: 'A login to this service failed.',
      why: 'Usually a wrong or expired password; repeated failures from one source are password guessing.',
      check: ['Check whether the user and source are expected and whether it repeats.'],
    },
    tr: {
      title: 'Başarısız oturum açma',
      what: 'Bu servise oturum açma başarısız oldu.',
      why: 'Genellikle yanlış veya süresi dolmuş parola; tek kaynaktan tekrarlayan hatalar parola tahminidir.',
      check: ['Kullanıcının ve kaynağın beklenen olup olmadığını ve tekrarlanıp tekrarlanmadığını kontrol edin.'],
    },
  },
  {
    id: 'group-syscheck', groups: ['syscheck'],
    en: {
      title: 'File integrity event',
      what: 'File integrity monitoring detected a change to a monitored file, folder or registry key.',
      why: 'Mostly updates and administration; unexpected changes in system or web folders need an explanation.',
      check: ['Look at the path and match the change to planned work.'],
    },
    tr: {
      title: 'Dosya bütünlüğü olayı',
      what: 'Dosya bütünlüğü izleme, izlenen bir dosyada, klasörde veya kayıt defteri anahtarında değişiklik tespit etti.',
      why: 'Çoğunlukla güncellemeler ve yönetim işleri; sistem veya web klasörlerindeki beklenmeyen değişiklikler açıklanmalıdır.',
      check: ['Yola bakın ve değişikliği planlı bir işle eşleştirin.'],
    },
  },
  {
    id: 'group-web-attack', groups: ['sql_injection', 'sqlinjection', 'xss', 'web_scan', 'attack', 'appsec'],
    en: {
      title: 'Web attack or scan',
      what: 'A request to a web application matched an attack or scanning pattern.',
      why: 'Automated scanners hit every public site daily; your own scanner or a penetration test looks the same.',
      check: ['Check the response code: rejected requests are noise, successful ones need a look.'],
    },
    tr: {
      title: 'Web saldırısı veya taraması',
      what: 'Bir web uygulamasına gelen istek saldırı ya da tarama kalıbıyla eşleşti.',
      why: 'Otomatik tarayıcılar internete açık her siteye her gün gelir; kendi tarayıcınız ya da sızma testi de aynı görünür.',
      check: ['Yanıt koduna bakın: reddedilen istekler gürültüdür, başarılı olanlar incelenmelidir.'],
    },
  },
  {
    id: 'group-malware', groups: ['virus', 'malware', 'rootcheck', 'yara'],
    en: {
      title: 'Malware or anomaly detection',
      what: 'A malware scanner or anomaly check reported a finding on this system.',
      why: 'Real malware, a potentially unwanted tool, or a false positive on an admin tool or installer.',
      check: ['Identify the file or finding in the log line and how it got there.', 'Quarantine it and scan the system if it is real.'],
    },
    tr: {
      title: 'Zararlı yazılım veya anomali tespiti',
      what: 'Bir zararlı yazılım tarayıcısı ya da anomali kontrolü bu sistemde bulgu bildirdi.',
      why: 'Gerçek zararlı yazılım, istenmeyen bir araç ya da bir yönetim aracı veya kurulum dosyasındaki yanlış alarm.',
      check: ['Log satırındaki dosyayı veya bulguyu ve oraya nasıl geldiğini belirleyin.', 'Gerçekse karantinaya alın ve sistemi tarayın.'],
    },
  },
  {
    id: 'group-account', groups: ['adduser', 'account_changed', 'group_changed', 'win_group_changed', 'group_created', 'group_deleted'],
    en: {
      title: 'Account or group change',
      what: 'A user account or group was created, changed or deleted.',
      why: 'Routine administration; unexpected new accounts or privileged group changes can be an attacker keeping access.',
      check: ['Confirm who made the change and that it was requested.'],
    },
    tr: {
      title: 'Hesap veya grup değişikliği',
      what: 'Bir kullanıcı hesabı ya da grup oluşturuldu, değiştirildi veya silindi.',
      why: 'Rutin yönetim işi; beklenmeyen yeni hesaplar veya yetkili grup değişiklikleri erişimi koruyan bir saldırgan olabilir.',
      check: ['Değişikliği kimin yaptığını ve talep edildiğini doğrulayın.'],
    },
  },
  {
    id: 'group-sysmon', groups: ['sysmon', 'sysmon_eid1_detections', 'sysmon_eid11_detections', 'sysmon_process-anomalies', 'powershell', ' powershell'],
    en: {
      title: 'Suspicious process, file or PowerShell activity (Sysmon)',
      what: 'A Sysmon or PowerShell rule matched behaviour that attackers often use: an unusual parent/child process, a script or executable dropped in a temp or system folder, encoded PowerShell, or a tool used in an unusual way.',
      why: 'Software installers, management agents, login scripts and administrators trigger many of these. The same behaviour is used by malware, so context decides.',
      check: ['Read the process, its command line, its parent and the user in the event.', 'Known management software: tune it out. Unknown binary or encoded command: investigate the machine.'],
    },
    tr: {
      title: 'Şüpheli süreç, dosya veya PowerShell etkinliği (Sysmon)',
      what: 'Bir Sysmon veya PowerShell kuralı saldırganların sık kullandığı bir davranışla eşleşti: alışılmadık üst/alt süreç, geçici veya sistem klasörüne bırakılan script ya da çalıştırılabilir dosya, kodlanmış PowerShell veya alışılmadık biçimde kullanılan bir araç.',
      why: 'Yazılım kurulumları, yönetim ajanları, oturum açma scriptleri ve yöneticiler bunların çoğunu tetikler. Aynı davranışı zararlı yazılım da kullanır; bağlam belirleyicidir.',
      check: ['Olaydaki süreci, komut satırını, üst sürecini ve kullanıcıyı okuyun.', 'Bilinen yönetim yazılımı ise hariç tutun. Bilinmeyen dosya veya kodlanmış komut ise makineyi inceleyin.'],
    },
  },
  {
    id: 'group-sudo', groups: ['sudo', 'su'],
    en: {
      title: 'sudo / su event',
      what: 'A user used or tried to use sudo or su to change privileges.',
      why: 'Normal for administrators; unusual users or commands deserve a question.',
      check: ['Check the user and the command in the log line.'],
    },
    tr: {
      title: 'sudo / su olayı',
      what: 'Bir kullanıcı yetki değiştirmek için sudo veya su kullandı ya da kullanmayı denedi.',
      why: 'Yöneticiler için olağandır; alışılmadık kullanıcılar veya komutlar sorgulanmalıdır.',
      check: ['Log satırındaki kullanıcıya ve komuta bakın.'],
    },
  },
  {
    id: 'group-availability', groups: ['service_availability', 'system_error', 'low_diskspace'],
    en: {
      title: 'Service or system availability problem',
      what: 'A service or the system reported an error that can affect availability.',
      why: 'Resource shortage, a crash or a configuration problem. Operational, not usually a security event.',
      check: ['Read the log line and check whether the service is running.'],
    },
    tr: {
      title: 'Servis veya sistem erişilebilirlik sorunu',
      what: 'Bir servis ya da sistem erişilebilirliği etkileyebilecek bir hata bildirdi.',
      why: 'Kaynak yetersizliği, çökme ya da yapılandırma sorunu. Operasyoneldir, genellikle güvenlik olayı değildir.',
      check: ['Log satırını okuyun ve servisin çalışıp çalışmadığını kontrol edin.'],
    },
  },
  {
    id: 'group-recon', groups: ['recon', 'connection_attempt', 'firewall_drop', 'multiple_drops'],
    en: {
      title: 'Scan or connection attempts',
      what: 'A source made connection attempts that look like scanning or probing.',
      why: 'Internet background scanning, or an internal scanner or misconfigured client.',
      check: ['External: usually noise. Internal: find the machine and the reason.'],
    },
    tr: {
      title: 'Tarama veya bağlantı denemeleri',
      what: 'Bir kaynak tarama ya da yoklamaya benzeyen bağlantı denemeleri yaptı.',
      why: 'İnternetin olağan tarama trafiği ya da iç ağda bir tarayıcı veya yanlış yapılandırılmış istemci.',
      check: ['Dış kaynak: genellikle gürültü. İç kaynak: makineyi ve nedenini bulun.'],
    },
  },
];
