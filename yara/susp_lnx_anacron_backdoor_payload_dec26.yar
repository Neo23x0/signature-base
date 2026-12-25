rule SUSP_LNX_Anacron_Backdoor_Payload_Dec26 {
   meta:
      description = "Detects a suspicious file that could be a payload prepared for the backdoor in anacron, which would run it as root"
      author = "Florian Roth"
      date = "2026-12-25"
      reference = "https://www.openwall.com/lists/oss-security/2026/12/24/12"
      reference2 = "https://salsa.debian.org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb"
      score = 60
      id = "d20f51e6-4ce8-42a7-873d-4aedcfc116c5"
   strings:
      // regular anacron temp files start with a mail header
      $fp1 = "From: Anacron <" ascii
   condition:
      // size, folder and name prefix are hard-coded in the backdoor, whatever tool the attacker uses
      filesize == 4096
      and filepath == "/tmp"
      and filename startswith "anacron-"
      and not $fp1 at 0
}
