/*
   Safety Checker - règles YARA
   ----------------------------
   Chaque règle porte des textes en langage simple, affichés à l'utilisateur :
     severity    : danger | warning | notice | info
     title       : titre court
     explanation : une ou deux phrases compréhensibles par un non-spécialiste
   Ajoutez vos propres fichiers .yar dans ce dossier : ils sont chargés automatiquement.
*/

rule EICAR_Test_File
{
    meta:
        severity = "danger"
        title = "Fichier de test antivirus (EICAR)"
        explanation = "C'est le fichier inoffensif standard qui sert à tester les antivirus. Ce n'est pas un vrai virus, mais tous les antivirus le traitent comme tel - Safety Checker aussi."
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule PowerShell_Download_And_Run
{
    meta:
        severity = "danger"
        title = "Commandes cachées qui téléchargent et lancent un programme"
        explanation = "Ce fichier contient des commandes PowerShell qui téléchargent quelque chose sur Internet et le lancent. C'est ainsi que s'installent de nombreux virus."
    strings:
        $ps1 = "powershell" nocase
        $ps2 = "pwsh" nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $dl4 = "Net.WebClient" nocase
        $dl5 = "Start-BitsTransfer" nocase
        $dl6 = "Invoke-RestMethod" nocase
        $run1 = "Invoke-Expression" nocase
        $run2 = /\bIEX\b/ nocase
        $run3 = "Start-Process" nocase
    condition:
        (any of ($dl*) and any of ($run*)) or (any of ($ps*) and any of ($dl*))
}

rule PowerShell_Encoded_Command
{
    meta:
        severity = "danger"
        title = "Commande PowerShell déguisée"
        explanation = "Ce fichier contient une commande PowerShell écrite sous forme brouillée (codée) pour que ni les personnes ni les antivirus ne puissent la lire. Les fichiers honnêtes ne font presque jamais cela."
    strings:
        $enc = /(powershell|pwsh)(\.exe)?[^\n]{0,80}\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase
    condition:
        $enc
}

rule Windows_System_Tool_Abuse
{
    meta:
        severity = "danger"
        title = "Détourne des outils Windows pour télécharger quelque chose"
        explanation = "Ce fichier utilise des outils intégrés à Windows (comme mshta, certutil ou regsvr32) pour récupérer quelque chose sur Internet - une technique de virus bien connue."
    strings:
        $a = /mshta(\.exe)?\s+["']?(https?|vbscript|javascript):/ nocase
        $b = /certutil(\.exe)?\s+[^\n]{0,40}-urlcache/ nocase
        $c = /regsvr32(\.exe)?\s+[^\n]{0,60}\/i:https?:/ nocase
        $d = /bitsadmin(\.exe)?\s+[^\n]{0,40}\/transfer/ nocase
        $e = /rundll32(\.exe)?\s+[^\n]{0,40}javascript:/ nocase
        $f = /msiexec(\.exe)?\s+[^\n]{0,20}\/[iq][^\n]{0,20}https?:/ nocase
    condition:
        any of them
}

rule Script_Downloads_And_Runs
{
    meta:
        severity = "danger"
        title = "Commandes qui téléchargent et lancent un script"
        explanation = "Ce fichier contient des commandes qui téléchargent un script sur Internet et le lancent aussitôt (fréquent dans les arnaques visant Mac et Linux)."
    strings:
        $a = /curl\s+[^|\n]{1,300}\|\s*(sudo\s+)?(ba|z)?sh\b/ nocase
        $b = /wget\s+[^|\n]{1,300}\|\s*(sudo\s+)?(ba|z)?sh\b/ nocase
        $c = "bash -i >& /dev/tcp/" nocase
        $d = /\bnc(at)?\s+(-\w+\s+)*-e\s+\/bin\/(ba|z)?sh/ nocase
        $e = /osascript\s+-e\s+[^\n]{0,200}do shell script/ nocase
        $f = /echo\s+["']?[A-Za-z0-9+\/=]{60,}["']?\s*\|\s*base64\s+(-d|--decode)\s*\|\s*(ba|z)?sh/ nocase
    condition:
        any of them
}

rule Windows_Script_Dropper
{
    meta:
        severity = "danger"
        title = "Un script qui lance des programmes sur votre ordinateur"
        explanation = "Ce fichier contient du code de script Windows qui démarre des programmes ou télécharge des fichiers. Ce genre de script sert souvent à envoyer des virus par e-mail."
    strings:
        $obj1 = "WScript.Shell" nocase
        $obj2 = "Shell.Application" nocase
        $obj3 = "ActiveXObject" nocase
        $obj4 = "Scripting.FileSystemObject" nocase
        $act1 = ".Run(" nocase
        $act2 = ".Exec(" nocase
        $act3 = "ShellExecute" nocase
        $net1 = "MSXML2.XMLHTTP" nocase
        $net2 = "WinHttp.WinHttpRequest" nocase
        $net3 = "ADODB.Stream" nocase
    condition:
        any of ($obj*) and (any of ($act*) or any of ($net*))
}

rule HTML_Application
{
    meta:
        severity = "danger"
        title = "Un programme HTML (HTA)"
        explanation = "Ce fichier est une application HTML, qui s'exécute avec un accès complet à votre ordinateur. Elles ne servent presque qu'à des attaques."
    strings:
        $hta = "<hta:application" nocase
    condition:
        $hta
}

rule Office_DDE_Command
{
    meta:
        severity = "danger"
        title = "Un champ de document qui lance des commandes (DDE)"
        explanation = "Ce fichier contient un champ caché qui peut démarrer des programmes à l'ouverture du document."
    strings:
        $a = "DDEAUTO" nocase
        $b = /\bDDE\s+"?c:\\\\(windows|programdata)/ nocase
    condition:
        any of them
}

rule Website_Backdoor
{
    meta:
        severity = "danger"
        title = "Porte dérobée de site web (web shell)"
        explanation = "Ce fichier contient du code qui permet à un pirate de contrôler un serveur web à distance."
    strings:
        $a = /eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(/ nocase
        $b = /(system|shell_exec|passthru|exec|popen)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $c = /assert\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
    condition:
        any of them
}

rule Crypto_Recovery_Phrase_Request
{
    meta:
        severity = "warning"
        title = "On vous demande les mots secrets de votre portefeuille crypto"
        explanation = "Ce fichier parle de la « phrase de récupération » d'un portefeuille. Quiconque obtient ces mots peut vider le portefeuille. Ne les tapez et ne les envoyez jamais à personne."
    strings:
        $a = "seed phrase" nocase
        $b = "recovery phrase" nocase
        $c = "secret phrase" nocase
        $d = "phrase de r\xc3\xa9cup\xc3\xa9ration" nocase
        $e = "phrase secr\xc3\xa8te" nocase
        $f = "12-word" nocase
        $g = "24-word" nocase
        $w1 = "wallet" nocase
        $w2 = "portefeuille" nocase
        $w3 = "metamask" nocase
        $w4 = "ledger" nocase
        $w5 = "trust wallet" nocase
    condition:
        any of ($a, $b, $c, $d, $e, $f, $g) and any of ($w*)
}

rule Ransom_Note
{
    meta:
        severity = "warning"
        title = "Cela ressemble à une demande de rançon"
        explanation = "Ce texte affirme que vos fichiers ont été bloqués ou volés et demande un paiement. Le lire ne fait aucun mal, mais votre ordinateur est peut-être infecté : ne payez pas, déconnectez-le d'Internet et demandez l'aide d'un professionnel."
    strings:
        $a = "your files have been encrypted" nocase
        $b = "all your files are encrypted" nocase
        $c = "vos fichiers ont \xc3\xa9t\xc3\xa9 chiffr\xc3\xa9s" nocase
        $d = "vos fichiers ont \xc3\xa9t\xc3\xa9 crypt\xc3\xa9s" nocase
        $e = "decryption key" nocase
        $f = "cl\xc3\xa9 de d\xc3\xa9chiffrement" nocase
        $pay1 = "bitcoin" nocase
        $pay2 = "BTC" fullword
        $pay3 = ".onion" nocase
        $pay4 = "monero" nocase
    condition:
        any of ($a, $b, $c, $d, $e, $f) and any of ($pay*)
}
