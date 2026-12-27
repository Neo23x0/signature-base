rule apt28_win_zebrocy_golang_loader_modified {
   meta:
      description = "Detects unpacked modified APT28/Sofacy Zebrocy Golang."
      author = "@VK_Intel"
      date = "2018-12-25"
      modified = "2026-12-24"
      reference = "https://www.vkremez.com/2018/12/lets-learn-progression-of-apt28sofacy.html"
      id = "cce9ba6c-954c-5b13-a058-cdf7895d63fc"
   strings:
      // Go build
      $go = "Go build ID: " ascii

      $init = "main.init" ascii

      $scr_git = "github.com/kbina" ascii

      $s0 = "os/exec.(*Cmd).Run" ascii fullword
      $s1 = "net/http.(*http2clientConnReadLoop).processHeaders" ascii fullword
      $s2 = "os.MkdirAll" ascii fullword
      $s3 = "os.Getenv" ascii fullword
      $s4 = "io/ioutil.WriteFile" ascii fullword
   condition:
      uint16(0) == 0x5a4d
      and filesize < 5MB
      and all of them
}
