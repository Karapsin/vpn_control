import com.kardinal.vpncontrol.desktop.DesktopLinuxTerminalAuthorizationNativeTest;
import org.junit.runner.JUnitCore;
import org.junit.runner.Request;
import org.junit.runner.Result;

/** Run one opt-in JUnit4 test on the disposable VM's controlling terminal. */
public final class LinuxTerminalProbe {
    public static void main(String[] args) {
        String method = switch (System.getenv("VPN_CONTROL_NATIVE_TERMINAL_AUTH")) {
            case "cancel" -> "explicitTerminalPromptCancellationDoesNotAuthorizeCommand";
            case "success" -> "explicitTerminalPromptAuthorizesFixedHarmlessCommand";
            default -> throw new IllegalArgumentException("Invalid guest mode");
        };
        var test = DesktopLinuxTerminalAuthorizationNativeTest.class;
        Result result = new JUnitCore().run(Request.method(test, method));
        boolean ok = result.wasSuccessful() && result.getRunCount() == 1 &&
                result.getIgnoreCount() == 0 && result.getAssumptionFailureCount() == 0;
        System.out.printf(java.util.Locale.ROOT,
                "<testsuite name=\"%s\" tests=\"%d\" failures=\"%d\" errors=\"0\" skipped=\"%d\" time=\"%.3f\">" +
                "<testcase classname=\"%s\" name=\"%s\">%s</testcase></testsuite>%n",
                test.getName(), result.getRunCount(), result.getFailureCount(),
                result.getIgnoreCount() + result.getAssumptionFailureCount(),
                result.getRunTime() / 1000.0, test.getName(), method,
                ok ? "" : "<failure message=\"Guest test did not pass\"/>");
        result.getFailures().forEach(failure -> System.out.println(failure.getTrace()));
        if (!ok) System.exit(1);
    }
}
