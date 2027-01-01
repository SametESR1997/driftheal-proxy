export type Locale = 'en' | 'de' | 'pt-BR' | 'ja' | 'fr' | 'es'
export type Message = 'usage' | 'loginHint' | 'tokenPrompt' | 'loggedIn' | 'loggedOut' | 'notLoggedIn' | 'requestFailed' | 'invalidConfig' | 'help' | 'tunnelConnected' | 'tunnelReconnecting' | 'tunnelTargetRequired' | 'invalidTunnelTarget' | 'invalidTunnelEndpoint'

const messages: Record<Locale, Record<Message, string>> = {
  en: {
    usage: 'Usage', loginHint: 'Create an API token in DriftHeal Settings, then enter it below.', tokenPrompt: 'API token (hidden): ',
    loggedIn: 'CLI credentials saved.', loggedOut: 'CLI credentials removed.', notLoggedIn: 'Not logged in. Run “driftheal auth login”.',
    requestFailed: 'Request failed', invalidConfig: 'The CLI config file is invalid. Remove it and sign in again.',
    help: 'Commands: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject|revoke; schema infer|validate; tunnel open <endpoint-id> --target http://127.0.0.1:8080/path. Options: --api-url URL, --data JSON, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
    tunnelConnected: 'Secure tunnel connected. Press Ctrl+C to stop.', tunnelReconnecting: 'Tunnel disconnected; reconnecting.',
    tunnelTargetRequired: 'Set --target to the local service URL.', invalidTunnelTarget: 'The target must be an HTTP loopback URL with no credentials, query, or fragment.',
    invalidTunnelEndpoint: 'The tunnel endpoint ID is invalid.',
  },
  de: {
    usage: 'Verwendung', loginHint: 'Erstelle in den DriftHeal-Einstellungen ein API-Token und gib es unten ein.', tokenPrompt: 'API-Token (verborgen): ',
    loggedIn: 'CLI-Zugangsdaten gespeichert.', loggedOut: 'CLI-Zugangsdaten entfernt.', notLoggedIn: 'Nicht angemeldet. Führe „driftheal auth login“ aus.',
    requestFailed: 'Anfrage fehlgeschlagen', invalidConfig: 'Die CLI-Konfigurationsdatei ist ungültig. Entferne sie und melde dich erneut an.',
    help: 'Befehle: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject|revoke; schema infer|validate; tunnel open <endpoint-id> --target http://127.0.0.1:8080/path. Optionen: --api-url URL, --data JSON, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
    tunnelConnected: 'Sicherer Tunnel verbunden. Mit Strg+C beenden.', tunnelReconnecting: 'Tunnel getrennt; Verbindung wird wiederhergestellt.',
    tunnelTargetRequired: 'Gib mit --target die URL des lokalen Dienstes an.', invalidTunnelTarget: 'Das Ziel muss eine HTTP-Loopback-URL ohne Zugangsdaten, Abfrage oder Fragment sein.',
    invalidTunnelEndpoint: 'Die Tunnel-Endpunkt-ID ist ungültig.',
  },
  'pt-BR': {
    usage: 'Uso', loginHint: 'Crie um token de API nas configurações do DriftHeal e informe-o abaixo.', tokenPrompt: 'Token de API (oculto): ',
    loggedIn: 'Credenciais da CLI salvas.', loggedOut: 'Credenciais da CLI removidas.', notLoggedIn: 'Não conectado. Execute “driftheal auth login”.',
    requestFailed: 'Falha na solicitação', invalidConfig: 'O arquivo de configuração da CLI é inválido. Remova-o e entre novamente.',
    help: 'Comandos: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject|revoke; schema infer|validate; tunnel open <endpoint-id> --target http://127.0.0.1:8080/path. Opções: --api-url URL, --data JSON, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
    tunnelConnected: 'Túnel seguro conectado. Pressione Ctrl+C para parar.', tunnelReconnecting: 'Túnel desconectado; reconectando.',
    tunnelTargetRequired: 'Informe a URL do serviço local com --target.', invalidTunnelTarget: 'O destino deve ser uma URL HTTP de loopback sem credenciais, consulta ou fragmento.',
    invalidTunnelEndpoint: 'O ID do endpoint do túnel é inválido.',
  },
  ja: {
    usage: '使い方', loginHint: 'DriftHeal の設定で API トークンを作成し、以下に入力してください。', tokenPrompt: 'API トークン（非表示）: ',
    loggedIn: 'CLI の認証情報を保存しました。', loggedOut: 'CLI の認証情報を削除しました。', notLoggedIn: '未ログインです。「driftheal auth login」を実行してください。',
    requestFailed: 'リクエストに失敗しました', invalidConfig: 'CLI 設定ファイルが無効です。削除して再ログインしてください。',
    help: 'コマンド: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject|revoke; schema infer|validate; tunnel open <endpoint-id> --target http://127.0.0.1:8080/path。オプション: --api-url URL、--data JSON、--json、--no-color、--lang en|de|pt-BR|ja|fr|es。',
    tunnelConnected: '安全なトンネルに接続しました。停止するには Ctrl+C を押してください。', tunnelReconnecting: 'トンネルが切断されました。再接続しています。',
    tunnelTargetRequired: 'ローカルサービスの URL を --target で指定してください。', invalidTunnelTarget: '認証情報、クエリ、フラグメントを含まない HTTP ループバック URL を指定してください。',
    invalidTunnelEndpoint: 'トンネルのエンドポイント ID が無効です。',
  },
  fr: {
    usage: 'Utilisation', loginHint: 'Créez un jeton API dans les paramètres DriftHeal, puis saisissez-le ci-dessous.', tokenPrompt: 'Jeton API (masqué) : ',
    loggedIn: 'Identifiants CLI enregistrés.', loggedOut: 'Identifiants CLI supprimés.', notLoggedIn: 'Non connecté. Exécutez « driftheal auth login ».',
    requestFailed: 'Échec de la requête', invalidConfig: 'Le fichier de configuration CLI est invalide. Supprimez-le puis reconnectez-vous.',
    help: 'Commandes : auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject|revoke; schema infer|validate; tunnel open <endpoint-id> --target http://127.0.0.1:8080/path. Options : --api-url URL, --data JSON, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
    tunnelConnected: 'Tunnel sécurisé connecté. Appuyez sur Ctrl+C pour arrêter.', tunnelReconnecting: 'Tunnel déconnecté ; reconnexion en cours.',
    tunnelTargetRequired: 'Indiquez l’URL du service local avec --target.', invalidTunnelTarget: 'La cible doit être une URL HTTP loopback sans identifiants, requête ni fragment.',
    invalidTunnelEndpoint: 'L’identifiant du point de terminaison du tunnel est invalide.',
  },
  es: {
    usage: 'Uso', loginHint: 'Crea un token de API en los ajustes de DriftHeal e introdúcelo abajo.', tokenPrompt: 'Token de API (oculto): ',
    loggedIn: 'Credenciales de CLI guardadas.', loggedOut: 'Credenciales de CLI eliminadas.', notLoggedIn: 'No has iniciado sesión. Ejecuta «driftheal auth login».',
    requestFailed: 'Error en la solicitud', invalidConfig: 'El archivo de configuración de CLI no es válido. Elimínalo e inicia sesión de nuevo.',
    help: 'Comandos: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject|revoke; schema infer|validate; tunnel open <endpoint-id> --target http://127.0.0.1:8080/path. Opciones: --api-url URL, --data JSON, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
    tunnelConnected: 'Túnel seguro conectado. Pulsa Ctrl+C para detenerlo.', tunnelReconnecting: 'Túnel desconectado; reconectando.',
    tunnelTargetRequired: 'Indica la URL del servicio local con --target.', invalidTunnelTarget: 'El destino debe ser una URL HTTP de loopback sin credenciales, consulta ni fragmento.',
    invalidTunnelEndpoint: 'El ID del endpoint del túnel no es válido.',
  },
}

export function message(locale: Locale, key: Message): string {
  return messages[locale][key]
}
