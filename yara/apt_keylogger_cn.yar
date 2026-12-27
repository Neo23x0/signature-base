/*
	Yara Rule Set
	Author: Florian Roth
	Date: 2016-03-07
	Identifier: CN Keylogger APT
*/

rule Keylogger_CN_APT {
	meta:
		description = "Keylogger - generic rule for a Chinese variant"
		license = "Detection Rule License 1.1 https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
		author = "Florian Roth (Nextron Systems)"
		date = "2016-03-07"
    modified = "2026-12-27"
		score = 75
		hash = "3efb3b5be39489f19d83af869f11a8ef8e9a09c3c7c0ad84da31fc45afcf06e7"
		id = "7be0b175-05a4-5725-ba21-9438c0fcd740"
	strings:
      $x1 = "Mozilla/4.0 (compatible; MSIE6.0;Windows NT 5.1)" ascii fullword
      $x2 = "attrib -s -h -r c:\\ntldr" ascii fullword
      $x3 = "%sWindows NT %d.%d" ascii fullword
      $x4 = "Referer: http://%s/%s.aspx?n=" ascii fullword
      $x5 = "[-] Please select the mode,Server/Client." ascii fullword
      $x6 = "the parameters not less than three" ascii fullword
      $x7 = "-ftp -s <port> [path] [-t<minute>]" ascii fullword
      $x8 = "[+] Get list complete,total %d objects." ascii fullword
      $x9 = "[+] %s:%d Successfully connected services." ascii fullword
      $x10 = "[*] Not complete the task,whether to continue the transmission? (y/n)" ascii fullword
      $x11 = "[-] Connected to [%s:%d] failed!" ascii fullword
      $x12 = "[+] Takes %ld seconds, an average speed of %s/s, Download the complete!" ascii fullword
      $x13 = "[*] File upload %0.2f%%,Speed:%s/s%10s" ascii fullword
      $x14 = "%s\\cmd.exe /c %s >> \"%s\"" ascii fullword
      $x15 = "dir \"%SystemDrive%\\\" /s /a" ascii fullword
      $x16 = { 64 6C 6C 2E 64 6C 6C 00 67 65 74 75 72 6C }  /* dll.dll\x00geturl */
      $x17 = "\\~svchost.~tmp" ascii
      $x18 = "\\Trend_Updater.exe" ascii
      $x19 = "{66852A52-394A-11d3-B153-11C04F79FAA6}" ascii fullword

      $s1 = "\\cmd.exe /c \"systeminfo.exe >> " ascii fullword
      $s2 = "%s\\cmd.exe /c %s >> \"%s\"" ascii fullword
      $s3 = "shutdown.exe -r -t 0" ascii fullword
      $s4 = "dir \"%SystemDrive%\\\" /s /a" ascii fullword
      $s5 = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1;" ascii fullword
      $s6 = "http_s.exe" ascii fullword
      $s7 = "User Agent\\Post Platform\\" ascii
      $s8 = "desktop.tmp" ascii fullword
      $s9 = "\\support.icw" ascii
      $s10 = "agc.tmp" ascii fullword
      $s11 = "[Paste:%s]" ascii fullword
      $s12 = "[%s %s]%s" ascii fullword
   condition:
      (
         uint16(0) == 0x5a4d
         and filesize < 100KB
         and 1 of ($x*)
      )
      or 3 of them
}
