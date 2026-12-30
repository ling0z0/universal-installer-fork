package app.pwhs.universalinstaller.presentation.sync

import android.os.Bundle
import app.pwhs.universalinstaller.base.BaseActivity
import org.koin.androidx.viewmodel.ext.android.viewModel

class SyncActivity : BaseActivity() {

    private val viewModel: SyncViewModel by viewModel()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val initialTab = intent?.getIntExtra(EXTRA_INITIAL_TAB, TAB_SEND) ?: TAB_SEND
        setContentWithTheme {
            SyncScreen(
                viewModel = viewModel,
                initialTab = initialTab,
            )
        }
    }

    companion object {
        const val EXTRA_INITIAL_TAB = "extra_initial_tab"
        const val TAB_SEND = 0
        const val TAB_RECEIVE = 1
    }
}
