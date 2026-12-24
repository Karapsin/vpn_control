package com.kardinal.vpncontrol

import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidColdLauncherInstrumentedTest {
    /** Run this selector in a fresh process, with no provider call before the launcher. */
    @Test
    fun firstVisibleLauncherHasForegroundAdmissionWithoutAnEarlierProviderRead() {
        ActivityScenario.launch(MainActivity::class.java).use { screen ->
            screen.onActivity { activity ->
                assertTrue("MainActivity did not resume", activity.lifecycle.currentState == Lifecycle.State.RESUMED)
                assertTrue("The owner missed the launcher's first resume",
                    AndroidApplicationOwner.get(activity).foreground.ready())
            }
            screen.moveToState(Lifecycle.State.STARTED)
            screen.onActivity { activity ->
                assertFalse("Backgrounding the launcher retained foreground admission",
                    AndroidApplicationOwner.get(activity).foreground.ready())
            }
            screen.moveToState(Lifecycle.State.RESUMED)
            screen.onActivity { activity ->
                assertTrue("A later resume lost foreground admission",
                    AndroidApplicationOwner.get(activity).foreground.ready())
            }
        }
    }
}
