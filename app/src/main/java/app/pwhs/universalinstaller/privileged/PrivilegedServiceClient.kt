package app.pwhs.universalinstaller.privileged

import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import com.topjohnwu.superuser.ipc.RootService
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * App-process side handle on [PrivilegedRootService].
 *
 * First [obtain] spawns the root process (a few hundred ms) and binds; later calls reuse the
 * cached binder until the root process dies, at which point `pingBinder()` fails and we rebind.
 *
 * [obtain] blocks, so it must be called from a background thread — `RootService.bind` has to be
 * invoked on the main thread, which this does internally.
 */
internal object PrivilegedServiceClient {

    private const val DEFAULT_TIMEOUT_MS = 15_000L

    @Volatile private var service: IPrivilegedService? = null
    @Volatile private var connection: ServiceConnection? = null
    private val lock = Any()

    fun obtain(
        application: Application,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
    ): IPrivilegedService? {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "PrivilegedServiceClient.obtain blocks; call it on a background thread"
        }
        service?.let { if (it.asBinder().pingBinder()) return it }

        synchronized(lock) {
            service?.let { if (it.asBinder().pingBinder()) return it }

            val latch = CountDownLatch(1)
            val bound = AtomicReference<IPrivilegedService?>(null)
            val conn = object : ServiceConnection {
                override fun onServiceConnected(name: ComponentName?, binder: IBinder) {
                    bound.set(IPrivilegedService.Stub.asInterface(binder))
                    latch.countDown()
                }

                override fun onServiceDisconnected(name: ComponentName?) {
                    service = null
                    connection = null
                }
            }

            Handler(Looper.getMainLooper()).post {
                try {
                    RootService.bind(
                        Intent(application, PrivilegedRootService::class.java),
                        conn,
                    )
                } catch (_: Throwable) {
                    latch.countDown()
                }
            }

            if (!latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                runCatching { RootService.unbind(conn) }
                return null
            }
            val svc = bound.get() ?: return null
            service = svc
            connection = conn
            return svc
        }
    }

    /** Drops the binding so the root process can be reaped when the caller is done scanning. */
    fun release() {
        synchronized(lock) {
            connection?.let { runCatching { RootService.unbind(it) } }
            connection = null
            service = null
        }
    }
}