package com.kardinal.vpncontrol.desktop

import com.sun.jna.platform.win32.Advapi32
import com.sun.jna.platform.win32.Advapi32Util
import com.sun.jna.platform.win32.Kernel32
import com.sun.jna.platform.win32.WinError
import com.sun.jna.platform.win32.WinNT
import com.sun.jna.ptr.IntByReference
import java.lang.ref.Reference

/** The caller owns the token handle. The SID points inside the TokenUser buffer. */
internal fun windowsTokenSid(token: WinNT.HANDLE): String {
    val info = WinNT.TOKEN_INFORMATION_CLASS.TokenUser
    val size = IntByReference()
    val api = Advapi32.INSTANCE
    check(!api.GetTokenInformation(token, info, null, 0, size))
    check(Kernel32.INSTANCE.GetLastError() == WinError.ERROR_INSUFFICIENT_BUFFER)
    val capacity = size.value
    check(capacity in 1..65536)
    val user = WinNT.TOKEN_USER(capacity)
    try {
        check(api.GetTokenInformation(token, info, user, capacity, size))
        check(size.value in 1..capacity)
        return Advapi32Util.convertSidToStringSid(checkNotNull(user.User.Sid))
    } finally {
        // JNA exposes the nested SID as a borrowed pointer without a reference to its owner.
        Reference.reachabilityFence(user)
    }
}
