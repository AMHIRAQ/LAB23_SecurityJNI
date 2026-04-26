package com.example.securityjni;

import androidx.appcompat.app.AppCompatActivity;
import android.os.Bundle;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

public class MainActivity extends AppCompatActivity {

    // Méthodes natives de sécurité
    public native boolean isDeviceRooted();
    public native boolean isEmulator();
    public native boolean isDebuggerAttached();
    public native int computeChecksum(String input);
    public native int validatePassword(String password);
    public native String runSecurityCheck();

    static {
        System.loadLibrary("native-lib");
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        TextView tvRoot = findViewById(R.id.tvRoot);
        TextView tvEmulator = findViewById(R.id.tvEmulator);
        TextView tvDebugger = findViewById(R.id.tvDebugger);
        TextView tvReport = findViewById(R.id.tvReport);
        TextView tvChecksum = findViewById(R.id.tvChecksum);
        TextView tvPasswordScore = findViewById(R.id.tvPasswordScore);

        EditText etPassword = findViewById(R.id.etPassword);
        Button btnCheckPassword = findViewById(R.id.btnCheckPassword);
        Button btnRefresh = findViewById(R.id.btnRefresh);

        // Lancer les vérifications au démarrage
        runAllChecks(tvRoot, tvEmulator, tvDebugger, tvReport, tvChecksum);

        // Bouton : vérifier le mot de passe
        btnCheckPassword.setOnClickListener(v -> {
            String password = etPassword.getText().toString();
            if (password.isEmpty()) {
                tvPasswordScore.setText("Entrez un mot de passe");
                return;
            }
            int score = validatePassword(password);
            String message = "Score : " + score + "/5 - ";
            switch (score) {
                case 0:
                case 1: message += "Tres faible"; break;
                case 2: message += "Faible"; break;
                case 3: message += "Moyen"; break;
                case 4: message += "Fort"; break;
                case 5: message += "Tres fort"; break;
            }
            tvPasswordScore.setText(message);
        });

        // Bouton : relancer les vérifications
        btnRefresh.setOnClickListener(v -> {
            runAllChecks(tvRoot, tvEmulator, tvDebugger, tvReport, tvChecksum);
        });
    }

    private void runAllChecks(TextView tvRoot, TextView tvEmulator,
                              TextView tvDebugger, TextView tvReport,
                              TextView tvChecksum) {

        // 1) Root
        boolean rooted = isDeviceRooted();
        tvRoot.setText("Root : " + (rooted ? "DETECTE (danger)" : "OK"));

        // 2) Emulateur
        boolean emulator = isEmulator();
        tvEmulator.setText("Emulateur : " + (emulator ? "DETECTE" : "OK"));

        // 3) Debugger
        boolean debugged = isDebuggerAttached();
        tvDebugger.setText("Debugger : " + (debugged ? "ATTACHE (danger)" : "OK"));

        // 4) Checksum d'une chaine de test
        int checksum = computeChecksum("AndroidSecurityTest");
        tvChecksum.setText("Checksum test = " + checksum);

        // 5) Rapport global
        String report = runSecurityCheck();
        tvReport.setText(report);
    }
}