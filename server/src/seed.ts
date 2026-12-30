import { db } from './db';
import { config } from './config';
import { assertNoDevelopmentCredentialsInDatabase, hashPassword } from './auth';

try {
  await assertNoDevelopmentCredentialsInDatabase();

  const exists = (await db
    .prepare('SELECT id FROM users WHERE username=?')
    .get(config.admin.username)) as { id: number } | undefined;
  if (!exists) {
    const expire =
      config.admin.expireAt ??
      (config.admin.plan === 'trial' ? new Date(Date.now() + 7 * 864e5).toISOString() : null);
    const passwordHash = await hashPassword(config.admin.password);
    await db
      .prepare('INSERT INTO users(username,password_hash,role,plan,expire_at) VALUES(?,?,?,?,?)')
      .run(config.admin.username, passwordHash, 'admin', config.admin.plan, expire);
    console.log('✓ 已创建管理员:', config.admin.username);
  } else {
    if (config.admin.updateMembership) {
      await db
        .prepare('UPDATE users SET plan=?,expire_at=? WHERE id=?')
        .run(config.admin.plan, config.admin.expireAt, exists.id);
      console.log('✓ 已更新管理员会员状态:', config.admin.plan, config.admin.expireAt || 'never');
    }
    console.log('· 管理员已存在:', config.admin.username);
  }

  const tok = await db
    .prepare('SELECT id FROM ingest_tokens WHERE token=?')
    .get(config.defaultIngestToken);
  if (!tok) {
    await db
      .prepare('INSERT INTO ingest_tokens(token,name,source) VALUES(?,?,?)')
      .run(config.defaultIngestToken, '默认接入', 'ghost');
    console.log('✓ 已创建默认接入 token');
  }

  if (!config.isProduction && config.usingDevelopmentCredentials) {
    console.warn(
      '! 当前为本地开发凭据；生产环境必须显式设置 JWT_SECRET、ADMIN_USER、ADMIN_PASS、INGEST_TOKEN',
    );
  }
  console.log('✓ seed 完成');
} finally {
  await db.close();
}
