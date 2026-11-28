package proxywatch;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public final class ProxyChangeReceiver extends BroadcastReceiver {
    private final long id;

    public ProxyChangeReceiver(long id) {
        this.id = id;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        changed(id);
    }

    // Bound with RegisterNatives: the class lives in its own class loader, where the
    // library's exported symbols are never looked up.
    private static native void changed(long id);
}
