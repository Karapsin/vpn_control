package com.kardinal.vpncontrol

import android.content.BroadcastReceiver
import android.content.Intent
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/** The old process is gone. Dynamic registrations cannot receive this update. */
class AndroidUpdateReplacementManifestTest {
    private fun Element.android(key: String): String =
        getAttributeNS("http://schemas.android.com/apk/res/android", key)

    private fun Element.children(name: String): List<Element> =
        (0 until childNodes.length).mapNotNull { childNodes.item(it) as? Element }
            .filter { it.tagName == name }

    @Test fun replacementReachesOnePrivateReceiverInTheNewOwnerProcess() {
        val manifest = listOf(File("src/main/AndroidManifest.xml"), File("app/src/main/AndroidManifest.xml"))
            .first { it.isFile }
        val app = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(manifest).documentElement.children("application").single()
        val receivers = app.children("receiver").filter { receiver ->
            receiver.android("enabled") != "false" && receiver.children("intent-filter").any { filter ->
                filter.children("data").isEmpty() &&
                    filter.children("action").any { it.android("name") == Intent.ACTION_MY_PACKAGE_REPLACED }
            }
        }
        assertEquals("A new process needs one receiver for the replacement broadcast", 1, receivers.size)
        val receiver = receivers.single()
        assertEquals("false", receiver.android("exported"))
        assertEquals(app.android("process"), receiver.android("process"))
        val name = receiver.android("name")
        val qualified = if (name.startsWith(".")) "com.kardinal.vpncontrol$name" else name
        val target = Class.forName(qualified, false, javaClass.classLoader)
        assertTrue(BroadcastReceiver::class.java.isAssignableFrom(target))
        target.getConstructor()
    }
}
