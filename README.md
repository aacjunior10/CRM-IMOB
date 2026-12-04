# Casa Norte CRM

CRM imobiliário com login individual, sessões simultâneas e administração de contas. O cadastro aceita 15 ou mais usuários; não há limite configurado.

## Requisitos

- Python 3.10 ou mais recente
- Para o servidor local com SQLite, nenhuma biblioteca externa
- Para o aplicativo ASGI e PostgreSQL na Vercel, `pip install -r requirements.txt`

## Primeiro acesso

No terminal do VS Code, na pasta do projeto, crie a primeira conta administradora:

```powershell
python manage_users.py create --name "Marina Costa" --username marina --email marina@exemplo.com --role admin
```

Digite e confirme uma senha com pelo menos 12 caracteres quando solicitado. A senha não aparece no terminal nem fica no código.

Inicie o servidor para aceitar acesso remoto na rede local:

```powershell
$env:CRM_HOST = "0.0.0.0"
python server.py
```

Abra `http://127.0.0.1:8000` no próprio computador ou `http://SEU_IP_DA_REDE:8000` em outros dispositivos da mesma rede, entre com a conta criada e use **Acessos da equipe** para cadastrar as demais pessoas. As contas são independentes e o servidor aceita sessões concorrentes.


Na tela de login, o link **Criar cadastro de acesso** permite que corretores enviem uma solicitação de conta. Esses cadastros recebem sempre o perfil **Equipe**, ficam pendentes e só podem entrar após aprovação de um administrador. Contas criadas diretamente na área administrativa já ficam aprovadas.

No cadastro do corretor, o e-mail é obrigatório, a foto de perfil é opcional e a senha deve ser repetida para confirmar que foi digitada corretamente. São aceitas imagens PNG, JPEG ou WebP de até 512 KB; o e-mail aparece na lista de acessos administrativos.

Na tela de login, use **Mostrar** para conferir a senha digitada. O link **Esqueci minha senha** envia uma mensagem ao e-mail cadastrado, com um link de uso único válido por 30 minutos. A nova senha deve ter pelo menos 12 caracteres; redefini-la encerra todas as sessões da conta. Contas criadas por um administrador ou pela linha de comando precisam ter e-mail cadastrado. Se o envio de e-mail não estiver configurado ou a conta não possuir e-mail, solicite a redefinição a um administrador. O administrador também pode usar **Redefinir senha** em **Acessos da equipe**; para redefinir a própria senha, use `python manage_users.py reset-password --username SEU_USUARIO` no terminal do servidor.

Na lista de **Acessos da equipe**, um administrador pode excluir permanentemente outra conta pelo botão **Excluir**. A tela pede confirmação antes da exclusão. A conta do administrador conectado não pode ser excluída por essa tela, e o último administrador ativo deve ser mantido.

## Operação

```powershell
python manage_users.py list
python manage_users.py create --name "Nome da pessoa" --username pessoa --email pessoa@exemplo.com
python manage_users.py disable --username pessoa
python manage_users.py enable --username pessoa
python manage_users.py reset-password --username pessoa
python manage_users.py set-role --username pessoa --role admin
```

Os usuários, sessões e leads compartilhadas ficam no banco de dados configurado. Senhas são derivadas com PBKDF2-HMAC-SHA256; o servidor armazena somente hashes com salt. Após cinco tentativas incorretas para o mesmo usuário e endereço, o login é bloqueado por 15 minutos. Após 30 minutos sem interação, a sessão é encerrada e o usuário precisa fazer login novamente. Desativar uma conta encerra suas sessões.

No cadastro de proprietários, é possível incluir vários imóveis para o mesmo titular. A disponibilidade é definida individualmente para cada imóvel como **Disponível** ou **Indisponível**; cadastros antigos com um único imóvel continuam sendo exibidos.

Na lista de proprietários, **Excluir** remove o cadastro do titular e todos os imóveis associados após confirmação. Contas da Equipe só podem excluir proprietários que cadastraram; administradores podem excluir qualquer cadastro.

Na **Agenda**, navegue entre meses, selecione uma data e use **Agendar cliente** para vincular um atendimento a uma lead cadastrada. Os agendamentos mostram contato e imóvel do cliente e podem ser editados, remarcados ou excluídos; lembretes registrados nas leads continuam aparecendo normalmente.

Contas da **Equipe** visualizam e alteram somente leads, proprietários e agendamentos que cadastraram; documentos e operações de uma lead também respeitam esse limite. Administradores continuam com acesso a todos os registros. Cadastros anteriores a essa separação ficam sem responsável e continuam visíveis apenas para administradores.

## Acesso pela equipe

Para acesso por outros computadores da rede local, use `CRM_HOST=0.0.0.0`. Para acesso externo não exponha diretamente a internet: configure um proxy reverso com HTTPS, restrinja o acesso à rede da empresa, defina `CRM_TRUST_PROXY=1` e `CRM_HTTPS=1`, e encaminhe o tráfego ao servidor local. HTTPS é obrigatório fora do próprio computador para proteger senhas e cookies de sessão.

É possível definir `CRM_PORT` para personalizar a porta. Para uma instalação isolada que deliberadamente não use o banco remoto, `CRM_DATABASE` seleciona um arquivo SQLite local. As sessões usam tokens aleatórios criptograficamente seguros, armazenados no banco somente como hashes.

## Publicação na Vercel

O projeto também expõe as páginas e rotas da API pelo aplicativo ASGI em `app.py`. O arquivo `api/index.py` publica a função Python e `vercel.json` encaminha as rotas `/api/*` e as páginas dinâmicas (`/`, `/admin`, `/login`, `/cadastro`, `/recuperar-senha` e `/redefinir-senha`) para ela, preservando o caminho original. Isso permite que o servidor mostre o login quando não há sessão e encerre a navegação no painel após o logout. Na Vercel, vincule um banco PostgreSQL gerenciado (por exemplo, Neon) e configure a variável `DATABASE_URL` com a URL de conexão **pooled** do banco. Não salve essa URL nos arquivos do projeto. Faça um novo deploy depois de configurar a variável. Sem uma URL PostgreSQL, o aplicativo na Vercel falha explicitamente em vez de gravar dados em um disco temporário.

Para habilitar **Esqueci minha senha**, configure no painel da Vercel, nos ambientes de produção e preview, as variáveis SMTP do provedor de e-mail: `SMTP_HOST`, `SMTP_PORT` (normalmente `587` para STARTTLS ou `465` para SSL), `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_SECURITY` (`starttls` ou `ssl`) e `APP_BASE_URL` (por exemplo, `https://casanorte.vercel.app`). Use um remetente autorizado pelo provedor e mantenha credenciais somente como variáveis de ambiente secretas; nunca as envie pelo chat nem as versione. Depois de salvar, faça um novo deploy. Sem essas configurações, o formulário informa que a recuperação está temporariamente indisponível; o sistema não confirma se o e-mail informado pertence a uma conta.

Crie/vincule o banco PostgreSQL antes do primeiro deploy. Cadastre `DATABASE_URL` no painel da Vercel para produção (e preview, se usado) e mantenha a URL de conexão somente em configurações locais ignoradas pelo Git ou como variável secreta na Vercel. Não envie a URL pelo chat nem a inclua no repositório.

Para copiar os dados atuais do SQLite, configure `DATABASE_URL` temporariamente no terminal local com a mesma URL segura do banco e execute:

```powershell
python migrate_sqlite_to_postgres.py --merge
```

O script copia contas, sessões, tentativas de login, leads, proprietários, documentos e agendamentos e mantém o arquivo SQLite original. Tabelas ausentes em bancos SQLite antigos são ignoradas. Por padrão, exige um PostgreSQL vazio. Use `--merge` para preservar os registros que já existem no remoto; a migração é cancelada integralmente se algum registro local não puder ser inserido sem conflito. Confira os totais depois da cópia. Se o banco migrado não tiver administrador, crie a conta usando a mesma `DATABASE_URL`:

```powershell
python manage_users.py create --name "Nome do administrador" --username admin --email admin@exemplo.com --role admin
```

Para operar localmente com o PostgreSQL remoto, mantenha `DATABASE_URL` no arquivo local ignorado `.env.local`; o servidor carrega essa variável automaticamente. Defina `CRM_REQUIRE_POSTGRES=1` nesse arquivo para impedir o uso acidental do SQLite se a conexão remota estiver ausente. Essa configuração local não é enviada à Vercel. No projeto Vercel, configure `DATABASE_URL` nos ambientes de produção e preview, conforme necessário, e nunca inclua credenciais em commits.
