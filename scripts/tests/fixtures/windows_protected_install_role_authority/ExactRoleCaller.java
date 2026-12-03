import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.TimeUnit;
import org.junit.internal.AssumptionViolatedException;

public final class ExactRoleCaller {
    public static void main(String[] args) throws Exception {
        // Initialise the host's JDK process implementation before changing the test's OS property.
        if (new ProcessBuilder("/usr/bin/true").start().waitFor() != 0) {
            throw new IllegalStateException("Unable to initialize POSIX process launcher");
        }
        String host = System.getProperty("os.name");
        String result = "pass";
        String message = "";
        try {
            System.setProperty("os.name", "Windows 10");
            Class<?> owner = Class.forName("com.kardinal.vpncontrol.desktop.DesktopWindowsInstallHelperRoleTest");
            owner.getMethod(args[0]).invoke(owner.getConstructor().newInstance());
        } catch (InvocationTargetException error) {
            Throwable cause = error.getCause();
            result = cause instanceof AssumptionViolatedException ? "assumption" :
                cause instanceof AssertionError ? "failure" : "error";
            message = cause.toString();
        } finally {
            System.setProperty("os.name", host);
        }
        System.out.println(result + " " + Base64.getEncoder().encodeToString(message.getBytes(StandardCharsets.UTF_8)));
    }
}
