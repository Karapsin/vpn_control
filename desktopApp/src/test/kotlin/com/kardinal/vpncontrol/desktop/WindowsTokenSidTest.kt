package com.kardinal.vpncontrol.desktop

import com.sun.jna.LastErrorException
import com.sun.jna.Memory
import com.sun.jna.platform.win32.WinNT
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.net.URLClassLoader
import java.nio.file.Files
import javax.tools.ToolProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

class WindowsTokenSidTest {
    @Test fun convertsInlineTokenSidBeforeAnAccountLookupCanInvalidateIt() {
        val root = Files.createTempDirectory("token-sid").toFile()
        try {
            val jna = jar(Memory::class.java)
            val platform = jar(WinNT::class.java)
            val compiler = checkNotNull(ToolProvider.getSystemJavaCompiler())
            val api = File(root, "Advapi32.java").apply { writeText(advapi) }
            val kernel = File(root, "Kernel32.java").apply { writeText(kernel32) }
            assertEquals(0, compiler.run(null, null, null, "-proc:none", "-classpath",
                listOf(jna, platform).joinToString(File.pathSeparator), "-d", root.path, api.path, kernel.path))
            val desktop = "com.kardinal.vpncontrol.desktop."
            val helper = desktop + "JnaWindowsVpnHelperNative"
            val classes = arrayOf(root, platform, jar(Class.forName(helper, false, javaClass.classLoader)))
            // Run the real product and JNA utilities with only the two OS bindings replaced.
            // Share JNA core with the parent to avoid reloading the native bridge.
            val loader = object : URLClassLoader(classes.map { it.toURI().toURL() }.toTypedArray(), javaClass.classLoader) {
                override fun loadClass(name: String, resolve: Boolean): Class<*> {
                    if (!name.startsWith(desktop) && !name.startsWith("com.sun.jna.platform.win32.")) {
                        return super.loadClass(name, resolve)
                    }
                    return findLoadedClass(name) ?: findClass(name)
                }
            }
            loader.use {
                val type = it.loadClass(helper)
                val native = type.getConstructor().newInstance()
                val query = type.getMethod("currentSid")
                val kernelType = it.loadClass("com.sun.jna.platform.win32.Kernel32")
                fun sid(id: Int): Any? {
                    kernelType.getMethod("select", Int::class.javaPrimitiveType).invoke(null, id)
                    try {
                        return query.invoke(native)
                    } finally {
                        assertEquals(id, kernelType.getMethod("closed").invoke(null))
                    }
                }
                assertEquals("S-1-5-18", sid(1))
                val invalid = assertFailsWith<InvocationTargetException> { sid(2) }
                assertEquals(1337, (invalid.cause as LastErrorException).errorCode)
                val denied = assertFailsWith<InvocationTargetException> { sid(3) }
                assertIs<IllegalStateException>(denied.cause)
            }
        } finally {
            root.deleteRecursively()
        }
    }

    private fun jar(type: Class<*>) = File(type.protectionDomain.codeSource.location.toURI())

    private val header = """
        package com.sun.jna.platform.win32;
        import com.sun.jna.*;
        import com.sun.jna.ptr.*;
    """.trimIndent()

    private val advapi = header + """
        public interface Advapi32 {
            Advapi32 INSTANCE = new Advapi32() {};
            // Keep the simulated native allocation valid even on the failing path.
            java.util.concurrent.atomic.AtomicReference<Structure> BUFFER = new java.util.concurrent.atomic.AtomicReference<>();
            byte[] SYSTEM = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
            default boolean OpenProcessToken(WinNT.HANDLE process, int access, WinNT.HANDLEByReference token) {
                if (access != WinNT.TOKEN_QUERY) throw new AssertionError();
                token.setValue(process);
                return true;
            }
            default boolean GetTokenInformation(WinNT.HANDLE h, int type, Structure out, int size, IntByReference n) {
                if (type != 1) throw new AssertionError();
                long id = Pointer.nativeValue(h.getPointer());
                n.setValue(64);
                if (out == null && size == 0) return Kernel32.fail(122);
                if (id == 3) return Kernel32.fail(5);
                if (size != 64) throw new AssertionError();
                BUFFER.set(out);
                Pointer buffer = out.getPointer();
                buffer.write(32, SYSTEM, 0, SYSTEM.length);
                if (id == 2) buffer.setByte(32, (byte)0);
                buffer.setPointer(0, buffer.share(32));
                out.read();
                return true;
            }
            default boolean LookupAccountSid(String server, WinNT.PSID sid, char[] name, IntByReference n,
                                             char[] domain, IntByReference d, PointerByReference use) {
                // Model reuse of the borrowed buffer during name resolution without freeing native
                // memory or relying on a GC schedule. The incoming SID must actually be valid.
                if (!java.util.Arrays.equals(sid.getBytes(), SYSTEM)) throw new AssertionError();
                sid.getPointer().setByte(0, (byte)0);
                return true;
            }
            default int GetLengthSid(WinNT.PSID sid) {
                if (!BUFFER.get().getPointer().share(32).equals(sid.getPointer())) throw new AssertionError();
                return SYSTEM.length;
            }
            default boolean ConvertSidToStringSid(WinNT.PSID sid, PointerByReference result) {
                if (!java.util.Arrays.equals(sid.getBytes(), SYSTEM)) return Kernel32.fail(1337);
                Kernel32.output("S-1-5-18", result);
                return true;
            }
        }
    """.trimIndent()

    private val kernel32 = header + """
        public interface Kernel32 {
            Kernel32 INSTANCE = new Kernel32() {};
            IntByReference CURRENT = new IntByReference();
            IntByReference CLOSED = new IntByReference();
            static void select(int id) { CURRENT.setValue(id); CLOSED.setValue(0); }
            static int closed() { return CLOSED.getValue(); }
            default WinNT.HANDLE GetCurrentProcess() {
                return new WinNT.HANDLE(Pointer.createConstant(CURRENT.getValue()));
            }
            default boolean CloseHandle(WinNT.HANDLE handle) {
                if (closed() != 0) throw new AssertionError();
                CLOSED.setValue((int)Pointer.nativeValue(handle.getPointer()));
                return true;
            }
            Memory TEXT = new Memory(128);
            IntByReference ERROR = new IntByReference();
            static boolean fail(int code) { ERROR.setValue(code); return false; }
            default int GetLastError() { return ERROR.getValue(); }
            static void output(String text, PointerByReference p) { TEXT.setWideString(0, text); p.setValue(TEXT); }
            default Pointer LocalFree(Pointer p) { return null; }
            default int FormatMessage(int flags, Pointer src, int code, int lang, PointerByReference result,
                                      int size, Pointer args) {
                output("Invalid SID", result);
                return 11;
            }
        }
    """.trimIndent()
}
