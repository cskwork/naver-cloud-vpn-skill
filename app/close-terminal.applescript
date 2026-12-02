on run argv
    set expectedTTY to item 1 of argv
    with timeout of 2 seconds
        tell application id "com.apple.Terminal"
            if (count of argv) is 1 then
                repeat with candidate in (get every window)
                    try
                        if (count tabs of candidate) is 1 and (tty of tab 1 of candidate) is expectedTTY then return id of candidate
                    end try
                end repeat
                return ""
            end if

            set windowID to item 2 of argv as integer
            repeat 12 times
                if not (exists window id windowID) then return
                set targetWindow to window id windowID
                if (count tabs of targetWindow) is not 1 then return
                set targetTab to tab 1 of targetWindow
                if tty of targetTab is not expectedTTY then return
                if not (busy of targetTab) then
                    close targetWindow
                    return
                end if
                delay 0.25
            end repeat
        end tell
    end timeout
end run
