package com.kardinal.vpncontrol

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlOperationId
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidControlInteractionLifecycleTest : LifecycleOwner {
    override val lifecycle = LifecycleRegistry.createUnsafe(this)

    @Test fun activitySubscribesAfterAttachingTheSession() {
        val path = "src/main/java/com/kardinal/vpncontrol/AndroidControlInteractionActivity.kt"
        val source = listOf(File(path), File("app/$path")).first { it.isFile }.readText()
        val creation = source.substringAfter("override fun onCreate(")
            .substringBefore("override fun onWindowFocusChanged(")
        val attached = creation.substringAfter("if (session == null)", "")
        assertTrue("The attached activity must recheck eligibility at the AndroidX resume event",
            attached.contains("lifecycle.observeInteractionResume(::continueWhenVisible)"))
    }

    @Test fun focusAndPermissionResultBeforeAndroidXResume() {
        val interactions = AndroidControlInteractions("owner")
        val token = interactions.create("on", ControlOperationId.ON)
        val session = requireNotNull(interactions.attach(token, "owner", null))
        var focused = false
        var returned = false
        var launches = 0
        fun checkVisibility() {
            if (!focused || lifecycle.currentState != Lifecycle.State.RESUMED) return
            if (interactions.action(token, session) == null) return
            if (returned) interactions.resolve(token, session, ControlCode.OK)
            else if (interactions.claimConsent(token, session)) launches++
        }
        lifecycle.observeInteractionResume(::checkVisibility)
        lifecycle.handleLifecycleEvent(Lifecycle.Event.ON_CREATE)
        lifecycle.handleLifecycleEvent(Lifecycle.Event.ON_START)
        lifecycle.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
        focused = true
        checkVisibility()
        assertEquals(1, launches)
        lifecycle.handleLifecycleEvent(Lifecycle.Event.ON_PAUSE)
        focused = false
        checkVisibility()

        // API 35 restored focus before delivering the result. Activity.onPostResume still saw STARTED.
        focused = true
        checkVisibility()
        returned = true
        checkVisibility()
        assertEquals(Lifecycle.State.STARTED, lifecycle.currentState)
        assertEquals(ControlOperationId.ON, interactions.action(token, session))
        lifecycle.handleLifecycleEvent(Lifecycle.Event.ON_RESUME)
        assertNull(interactions.action(token, session))
        assertEquals(ControlCode.OK, runBlocking { interactions.await(token) })
        checkVisibility()
        assertEquals(1, launches)
    }
}
