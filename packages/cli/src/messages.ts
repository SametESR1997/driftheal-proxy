export type Locale = 'en' | 'de' | 'pt-BR' | 'ja' | 'fr' | 'es'
export type Message = 'usage' | 'loginHint' | 'tokenPrompt' | 'loggedIn' | 'loggedOut' | 'notLoggedIn' | 'requestFailed' | 'invalidConfig' | 'help'

const messages: Record<Locale, Record<Message, string>> = {
  en: {
    usage: 'Usage', loginHint: 'Create an API token in DriftHeal Settings, then enter it below.', tokenPrompt: 'API token (hidden): ',
    loggedIn: 'CLI credentials saved.', loggedOut: 'CLI credentials removed.', notLoggedIn: 'Not logged in. Run “driftheal auth login”.',
    requestFailed: 'Request failed', invalidConfig: 'The CLI config file is invalid. Remove it and sign in again.',
    help: 'Commands: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject; schema infer|validate. Options: --api-url URL, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
  },
  de: {
    usage: 'Verwendung', loginHint: 'Erstelle in den DriftHeal-Einstellungen ein API-Token und gib es unten ein.', tokenPrompt: 'API-Token (verborgen): ',
    loggedIn: 'CLI-Zugangsdaten gespeichert.', loggedOut: 'CLI-Zugangsdaten entfernt.', notLoggedIn: 'Nicht angemeldet. Führe „driftheal auth login“ aus.',
    requestFailed: 'Anfrage fehlgeschlagen', invalidConfig: 'Die CLI-Konfigurationsdatei ist ungültig. Entferne sie und melde dich erneut an.',
    help: 'Befehle: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject; schema infer|validate. Optionen: --api-url URL, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
  },
  'pt-BR': {
    usage: 'Uso', loginHint: 'Crie um token de API nas configurações do DriftHeal e informe-o abaixo.', tokenPrompt: 'Token de API (oculto): ',
    loggedIn: 'Credenciais da CLI salvas.', loggedOut: 'Credenciais da CLI removidas.', notLoggedIn: 'Não conectado. Execute “driftheal auth login”.',
    requestFailed: 'Falha na solicitação', invalidConfig: 'O arquivo de configuração da CLI é inválido. Remova-o e entre novamente.',
    help: 'Comandos: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject; schema infer|validate. Opções: --api-url URL, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
  },
  ja: {
    usage: '使い方', loginHint: 'DriftHeal の設定で API トークンを作成し、以下に入力してください。', tokenPrompt: 'API トークン（非表示）: ',
    loggedIn: 'CLI の認証情報を保存しました。', loggedOut: 'CLI の認証情報を削除しました。', notLoggedIn: '未ログインです。「driftheal auth login」を実行してください。',
    requestFailed: 'リクエストに失敗しました', invalidConfig: 'CLI 設定ファイルが無効です。削除して再ログインしてください。',
    help: 'コマンド: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject; schema infer|validate。オプション: --api-url URL、--json、--no-color、--lang en|de|pt-BR|ja|fr|es。',
  },
  fr: {
    usage: 'Utilisation', loginHint: 'Créez un jeton API dans les paramètres DriftHeal, puis saisissez-le ci-dessous.', tokenPrompt: 'Jeton API (masqué) : ',
    loggedIn: 'Identifiants CLI enregistrés.', loggedOut: 'Identifiants CLI supprimés.', notLoggedIn: 'Non connecté. Exécutez « driftheal auth login ».',
    requestFailed: 'Échec de la requête', invalidConfig: 'Le fichier de configuration CLI est invalide. Supprimez-le puis reconnectez-vous.',
    help: 'Commandes : auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject; schema infer|validate. Options : --api-url URL, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
  },
  es: {
    usage: 'Uso', loginHint: 'Crea un token de API en los ajustes de DriftHeal e introdúcelo abajo.', tokenPrompt: 'Token de API (oculto): ',
    loggedIn: 'Credenciales de CLI guardadas.', loggedOut: 'Credenciales de CLI eliminadas.', notLoggedIn: 'No has iniciado sesión. Ejecuta «driftheal auth login».',
    requestFailed: 'Error en la solicitud', invalidConfig: 'El archivo de configuración de CLI no es válido. Elimínalo e inicia sesión de nuevo.',
    help: 'Comandos: auth login|logout|whoami; endpoints list|get|create|update|delete; events list|get|replay; rules list|test|approve|reject; schema infer|validate. Opciones: --api-url URL, --json, --no-color, --lang en|de|pt-BR|ja|fr|es.',
  },
}

export function message(locale: Locale, key: Message): string {
  return messages[locale][key]
}
