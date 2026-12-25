rule MAL_LNX_Anacron_Backdoor_Dec26 {
   meta:
      description = "Detects backdoored anacron binaries as shipped in Debian packages since December 2025, which allow a local attacker to run a prepared payload as root"
      author = "Florian Roth"
      date = "2026-12-25"
      reference = "https://www.openwall.com/lists/oss-security/2026/12/24/12"
      reference2 = "https://salsa.debian.org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb"
      hash = "7ba98e2438a1eaa6bc85b1907cb236511e8ed5ce02ece256f5f80e301076791f"
      hash = "a40bc516a8aa80954477d99ea212705733262da620888cae4cfa908db5aea223"
      score = 75
      id = "e2b02823-2425-4fb7-b963-dd5f484bf69a"
   strings:
      // hidden in the text of an error message: file size (8 bytes), SHA256 of the payload, "/usr/sbin/anacron"
      $x1 = "AAAAAAABKCDX8ts7Ik86X-Q2VTTTxku_iT9TKb6r1pjTxl-5OWTQHS91c3Ivc2Jpbi9hbmFjcm9u" ascii

      // same trick with any other payload hash: the legitimate output of the hash option uses "%s" here
      $x2 = "Hash for anacrontab:\nAAAAAA" ascii

      // only used in the functions that load the hidden hash and run the payload, not in the hash check for normal jobs
      $s1 = "Invalid env %s" ascii fullword
      $s2 = "Hash failure\n" ascii
      $s3 = "Message-ID:" ascii fullword
      $s4 = "Subject: Anacron job '" ascii
   condition:
      uint32be(0) == 0x7f454c46  // Linux ELF binary
      and filesize < 500KB
      and (
         1 of ($x*)
         or all of ($s*)
      )
}

rule MAL_LNX_Anacron_Backdoor_Source_Dec26 {
   meta:
      description = "Detects source code and patches that contain the backdoor added to the Debian version of anacron in December 2025"
      author = "Florian Roth"
      date = "2026-12-25"
      reference = "https://www.openwall.com/lists/oss-security/2026/12/24/12"
      reference2 = "https://salsa.debian.org/debian/anacron/-/commit/2ae4c0027845700e4ac8a9031c1804a0b318c8eb"
      score = 75
      id = "a1eea283-7cb6-4db1-bcfe-3c9ad21b1657"
   strings:
      // the backdoor is spread over several source files; each group covers one of them, so that every file matches on its own

      // readtab.c: loads the hidden hash and registers the hidden job
      $s1 = "setup_hash_index(char *path, job_rec *jr, char *id)" ascii
      $s2 = "store_hash(job_rec *jr, char *assign, unsigned char *hash, int size)" ascii
      $s3 = "env_hash_line(job_rec *jr, char *env)" ascii
      $s4 = "check_hash_env(void *nx, char *ind, int *init)" ascii

      // runjob.c: verifies the payload and turns it into the job command
      $s5 = "message_id_header(int fd, job_rec *jr)" ascii
      $s6 = "static int mailer_change = 0;" ascii
      $s7 = "/* add hash specific mail headers */" ascii

      // main.c: prepares the hidden job and keeps it out of the log
      $s8 = "#define NULL_SEN { NULL, (void*)&null_sen }" ascii
      $s9 = "while (job_array[j] != &sen_job_rec)" ascii

      // global.h: mutes the log while the hidden job is processed
      $s10 = "#define NEXT_CTX(p) ((void*)p->next)" ascii
      $s11 = "inline static int xinit(void *co, pint n)" ascii
   condition:
      filesize < 500KB
      and 2 of them
}

rule EXPL_LNX_Anacron_Backdoor_Traces_Dec26 {
   meta:
      description = "Detects traces left behind when the backdoor in anacron ran an attacker's payload as root"
      author = "Florian Roth"
      date = "2026-12-25"
      reference = "https://www.openwall.com/lists/oss-security/2026/12/24/12"
      reference2 = "https://www.openwall.com/lists/oss-security/2026/12/24/24"
      score = 80
      id = "e103f5e6-0748-4b06-b90c-8aef9d05ffb6"
   strings:
      // the backdoor writes a mail header into the payload file once the hash matched
      // header with the SHA256 of the attacker's payload
      $x1 = "Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0" ascii

      // any payload: the hidden job has no name, while anacron requires one for every job in an anacrontab,
      // and normal anacron mails have no Message-ID line after the header
      $s1 = "Subject: Anacron job '' on " ascii
      $s2 = "\n\nMessage-ID:" ascii
   condition:
      $x1
      or all of ($s*)
}
