on run argv
    -- Another Terminal window whose title terminal_connect.zsh marked as waiting for the OTP: bring it to the front and return its id.
    set ownTTY to item 1 of argv
    with timeout of 2 seconds
        tell application id "com.apple.Terminal"
            repeat with candidate in (get every window)
                try
                    set candidateTab to selected tab of candidate
                    set candidateName to name of candidate
                    if (tty of candidateTab) is not ownTTY and (busy of candidateTab) and ¬
                        candidateName contains "AIDT-VPN-WAITING" then
                        set index of candidate to 1
                        activate
                        return id of candidate
                    end if
                end try
            end repeat
        end tell
    end timeout
    return ""
end run
