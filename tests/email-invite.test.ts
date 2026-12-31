import { describe, expect, it, vi } from 'vitest';

const adminforthMock = vi.hoisted(() => {
  class AdminForthPlugin {
    adminforth: any;
    pluginInstanceId = 'test-plugin';

    constructor(public pluginOptions: any, _metaUrl: string) {}

    modifyResourceConfig(adminforth: any, _resourceConfig: any) {
      this.adminforth = adminforth;
    }

    componentPath(file: string) {
      return `component:${file}`;
    }
  }

  return {
    default: { Utils: { generatePasswordHash: async (password: string) => `hash:${password}` } },
    AdminForthPlugin,
    Filters: { EQ: (field: string, value: any) => ({ field, operator: 'eq', value }) },
    suggestIfTypo: () => null,
    afLogger: { warn: () => {} },
    interpretResource: vi.fn(),
    ActionCheckSource: { EditRequest: 'editRequest' },
    AllowedActionsEnum: { edit: 'edit' },
  };
});

vi.mock('adminforth', () => adminforthMock);

const EmailInvitePlugin = (await import('../index.js')).default;

const USER = { id: 1, email: 'invitee@example.com', password_hash: 'hash' };
const ADMIN_USER = { pk: 'admin-1', username: 'admin', dbUser: {} };
const LINK = 'https://admin.example.com/admin/set-password?token=TOKEN';

async function setup({ visibleToAdmin = true, editAllowed = true, ...options }: Record<string, any> = {}) {
  const adapter = { sendEmail: vi.fn(async () => ({})), validate: () => {} };
  const authResource: any = {
    resourceId: 'adminuser',
    columns: [{ name: 'id', primaryKey: true }, { name: 'email' }, { name: 'password' }],
  };
  const get = async (filter: any) => (filter.field === 'id' && filter.value === USER.id ? USER : null);
  const adminforth: any = {
    config: {
      auth: { usersResourceId: 'adminuser', passwordHashField: 'password_hash' },
      resources: [authResource],
      customization: { customPages: [], brandName: 'Test' },
      baseUrlSlashed: '/admin/',
    },
    auth: { issueJWT: () => 'TOKEN' },
    resource: () => ({ get, asUser: () => ({ get: visibleToAdmin ? get : async () => null }) }),
  };
  adminforthMock.interpretResource.mockResolvedValue({ allowedActions: { edit: editAllowed } });

  const plugin: any = new EmailInvitePlugin({
    emailField: 'email',
    passwordField: 'password',
    sendFrom: 'no-reply@example.com',
    adapter,
    expectedOrigin: 'https://admin.example.com',
    ...options,
  });
  await plugin.modifyResourceConfig(adminforth, authResource);
  const endpoints: Record<string, any> = {};
  plugin.setupEndpoints({ endpoint: (e: any) => { endpoints[e.path] = e; } });

  return {
    adapter,
    sentText: () => adapter.sendEmail.mock.calls[0][2],
    // what core passes to the create afterSave hook
    invite: (headers: Record<string, string>) => plugin.sendInviteEmail({
      recordId: USER.id, resource: authResource, record: USER, adminUser: ADMIN_USER, adminforth, extra: { headers },
    }),
    resend: () => endpoints['/plugin/test-plugin/resend-invite'].handler({
      body: { recordId: USER.id }, adminUser: ADMIN_USER, headers: {}, query: {}, cookies: [], requestUrl: '', response: {},
    }),
  };
}

describe('expectedOrigin option', () => {
  it.each([[undefined], [''], [[]]])('is required (%j)', async (expectedOrigin) => {
    await expect(setup({ expectedOrigin })).rejects.toThrow(/expectedOrigin is required/);
  });

  it.each(['admin.example.com', 'localhost:3000'])('must be an absolute URL (%s)', async (expectedOrigin) => {
    await expect(setup({ expectedOrigin })).rejects.toThrow(/not a valid absolute URL/);
  });
});

describe('invite link on user creation', () => {
  it('points to the expected origin and base url whatever Host the request has', async () => {
    const ctx = await setup();
    await ctx.invite({ host: 'evil.com', 'x-forwarded-proto': 'https', origin: 'https://evil.com' });
    expect(ctx.sentText()).toContain(LINK);
    expect(ctx.sentText()).not.toContain('evil.com');
  });

  it('keeps the origin the admin is on when it is one of the expected ones', async () => {
    const ctx = await setup({ expectedOrigin: ['https://admin.example.com', 'https://admin.example.org'] });
    await ctx.invite({ origin: 'https://admin.example.org' });
    expect(ctx.sentText()).toContain('https://admin.example.org/admin/set-password?token=TOKEN');
  });

  it.each([
    ['answers with an error', async () => ({ error: 'refused' })],
    ['throws', async () => { throw new Error('offline'); }],
  ])('keeps the user and returns a warning when the email adapter %s', async (_name, sendEmail) => {
    const ctx = await setup();
    ctx.adapter.sendEmail.mockImplementation(sendEmail);
    expect(await ctx.invite({})).toEqual({ ok: true, warning: expect.stringContaining('could not be sent') });
  });
});

describe('POST resend-invite', () => {
  it('sends the invite link to the expected origin', async () => {
    const ctx = await setup();
    expect(await ctx.resend()).toEqual({ ok: true });
    expect(ctx.sentText()).toContain(LINK);
  });

  it('gives an edit check of the user an empty newRecord', async () => {
    const ctx = await setup();
    adminforthMock.interpretResource.mockImplementation(async (_admin: any, _resource: any, { oldRecord, newRecord }: any) => (
      { allowedActions: { edit: oldRecord.id === USER.id && !('email' in newRecord) } }
    ));
    expect(await ctx.resend()).toEqual({ ok: true });
  });

  it('is refused to an admin who cannot edit the user', async () => {
    const ctx = await setup({ editAllowed: false });
    expect((await ctx.resend()).ok).toBe(false);
    expect(ctx.adapter.sendEmail).not.toHaveBeenCalled();
  });

  it('reports a user outside the admin row scope as not found', async () => {
    const ctx = await setup({ visibleToAdmin: false });
    expect(await ctx.resend()).toEqual({ ok: false, error: 'User not found' });
    expect(ctx.adapter.sendEmail).not.toHaveBeenCalled();
  });
});
