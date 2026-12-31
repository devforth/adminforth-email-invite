import AdminForth, { AdminForthPlugin, suggestIfTypo, Filters, afLogger, interpretResource, ActionCheckSource, AllowedActionsEnum } from "adminforth";
import type { IAdminForth, IHttpServer, AdminForthResourcePages, AdminForthResourceColumn, AdminForthDataTypes, AdminForthResource, AdminUser, HttpExtra } from "adminforth";
import type { PluginOptions } from './types.js';
import { z } from "zod";
import { createHash, randomUUID } from "crypto";

const setPasswordBodySchema = z.object({
  token: z.string(),
  password: z.string(),
}).strict();

const resendInviteBodySchema = z.object({
  recordId: z.union([z.string(), z.number()]),
}).strict();

const NOT_SENT_WARNING = 'The user was created, but the invitation email could not be sent. The reason is in the server log.';

export default class EmailInvitePlugin extends AdminForthPlugin {
  options: PluginOptions;
  authResource!: AdminForthResource;
  emailField!: AdminForthResourceColumn;
  emailConfirmedField?: AdminForthResourceColumn;
  passwordHashField!: string;
  primaryKeyColumn!: AdminForthResourceColumn;
  allowedOrigins!: string[];

  constructor(options: PluginOptions) {
    super(options, import.meta.url);
    this.options = options;
    this.shouldHaveSingleInstancePerWholeApp = () => true;
  }


  async modifyResourceConfig(adminforth: IAdminForth, resourceConfig: AdminForthResource) {
    super.modifyResourceConfig(adminforth, resourceConfig);

    if (!this.options.emailConfirmedField) {
      afLogger.warn('emailConfirmedField is not set in EmailPasswordReset options. Invintation link can be re-user many times until for the 7d without any limits, so we recommend to setup this field to prevent security issues')
    }
  
    if (!this.options.emailField) {
      throw new Error(`emailField is required and should be a name of field in auth resource`);
    }

    if (!this.options.sendFrom) {
      throw new Error(`sendFrom is required and should be a valid email address`);
    }

    if (!this.options.adapter) {
      throw new Error('Adapter is required. Please provide a valid email adapter in the plugin options.');
    }

    const origins = [this.options.expectedOrigin].flat();
    if (!origins.length || origins.some(o => !o)) {
      throw new Error(
        'EmailInvite: expectedOrigin is required. Set it to the admin panel origin(s) ' +
        '(e.g. "https://admin.example.com") so invite links can only point to a trusted host.'
      );
    }
    this.allowedOrigins = origins.map(o => {
      // "localhost:3000" parses as a URL with the scheme "localhost:" and the origin "null"
      const origin = URL.canParse(o) ? new URL(o).origin : 'null';
      if (origin === 'null') {
        throw new Error(`EmailInvite: expectedOrigin "${o}" is not a valid absolute URL/origin.`);
      }
      return origin;
    });

    if (!adminforth.config.auth) {
      throw new Error('Auth configuration is required for email invite plugin');
    }

    const authResource = adminforth.config.resources.find(r => r.resourceId === adminforth.config.auth!.usersResourceId);
    if (!authResource) {
      throw new Error(`Resource with id config.auth.usersResourceId=${adminforth.config.auth!.usersResourceId} not found`);
    }
    this.authResource = authResource;
    this.passwordHashField = adminforth.config.auth.passwordHashField;
    this.primaryKeyColumn = authResource.columns.find(c => c.primaryKey)!;

    const emailField = authResource.columns.find(f => f.name === this.options.emailField);
    if (!emailField) {
      const similar = suggestIfTypo(authResource.columns.map(f => f.name), this.options.emailField);

      throw new Error(`Field with name ${this.options.emailField} not found in resource ${authResource.resourceId}.
        ${similar ? `Did you mean ${similar}?` : ''}
      `);
    }
    this.emailField = emailField;

    if (!this.options.passwordField) {
      throw new Error(`passwordField is required to get password constraints and should be a name of virtual field in auth resource`);
    }

    const passwordField = authResource.columns.find(f => f.name === this.options.passwordField);
    if (!passwordField) {
      const similar = suggestIfTypo(authResource.columns.map(f => f.name), this.options.passwordField);

      throw new Error(`Field with name ${this.options.passwordField} not found in resource ${authResource.resourceId}.
        ${similar ? `Did you mean ${similar}?` : ''}
      `);
    }

    if (this.options.emailConfirmedField) {
      const emailConfirmedField = authResource.columns.find(f => f.name === this.options.emailConfirmedField);
      if (!emailConfirmedField) {
        const similar = suggestIfTypo(authResource.columns.map(f => f.name), this.options.emailConfirmedField);

        throw new Error(`Email confirmed field with name ${this.options.emailConfirmedField} not found in resource ${authResource.resourceId}.
          ${similar ? `Did you mean ${similar}?` : ''}
        `);
      }
      this.emailConfirmedField = emailConfirmedField;
    }

    if (!authResource.hooks) {
      authResource.hooks = {};
    }
    if (!authResource.hooks.create) {
      authResource.hooks.create = {};
    }
    
    if (!authResource.hooks.create.beforeSave) {
      authResource.hooks.create.beforeSave = [];
    }
    if (!Array.isArray(authResource.hooks.create.beforeSave)) {
      authResource.hooks.create.beforeSave = [authResource.hooks.create.beforeSave];
    }
    authResource.hooks.create.beforeSave.push(this.handleUserCreation.bind(this));

    if (!authResource.hooks.create.afterSave) {
      authResource.hooks.create.afterSave = [];
    }
    if (!Array.isArray(authResource.hooks.create.afterSave)) {
      authResource.hooks.create.afterSave = [authResource.hooks.create.afterSave];
    }
    authResource.hooks.create.afterSave.push(this.sendInviteEmail.bind(this));

    adminforth.config.customization.customPages.push({
      path: '/set-password',
      component: { 
        file: this.componentPath('SetPassword.vue'), 
        meta: { 
          sidebarAndHeader: "none",
          hideFromSearchEngines: true,
          pluginInstanceId: this.pluginInstanceId,
          passwordField: {
            minLength: passwordField.minLength,
            maxLength: passwordField.maxLength,
            validation: passwordField.validation
          }
        }
      }
    });
  }
  
  validateConfigAfterDiscover(adminforth: IAdminForth, resourceConfig: AdminForthResource) {
    this.options.adapter.validate();
  }

  instanceUniqueRepresentation(pluginOptions: any): string {
    return `single`;
  }

  passwordHashDigest(passwordHash: string | null | undefined): string {
    return createHash('sha256').update(passwordHash || '').digest('hex').slice(0, 16);
  }


  async handleUserCreation({ resource, adminUser, record, adminforth, extra }: {
    resource: AdminForthResource;
    adminUser: AdminUser;
    record: any;
    adminforth: IAdminForth;
    extra?: HttpExtra;
  }): Promise<{ok: boolean, error?: string}> {
    try {
      // Remove any password field from record since users will set it via invite
      if ('password' in record) {
        delete record.password;
      }

      record[this.passwordHashField] = await AdminForth.Utils.generatePasswordHash('TEMP_INVITE_PLACEHOLDER_' + randomUUID());

      if (this.options.emailConfirmedField && this.emailConfirmedField) {
        record[this.emailConfirmedField.name] = false;
      }

      return { ok: true };
    } catch (error) {
      console.error('Error in handleUserCreation:', error);
      return { ok: false, error: 'Failed to prepare user for creation' };
    }
  }

  async sendInviteEmail({ recordId, resource, record, adminUser, adminforth, extra }: {
    recordId: any;
    resource: AdminForthResource;
    record: any;
    adminUser: AdminUser;
    adminforth: IAdminForth;
    extra?: HttpExtra;
  }): Promise<{ok: boolean, error?: string, warning?: string}> {
    try {
      const email = record[this.options.emailField];
      const newRecordId = record[this.primaryKeyColumn.name];
      
      if (!email || !/\S+@\S+\.\S+/.test(email)) {
        console.warn('Email invite plugin: Invalid or missing email address');
        return { ok: true }; // Don't fail user creation for email issues
      }

      const brandName = adminforth.config.customization.brandName || 'Admin Panel';

       const inviteToken = adminforth.auth.issueJWT(
         { 
          email, 
          recordId: newRecordId,
          inviteEmail: true,
          ph: this.passwordHashDigest(record[this.passwordHashField])
        }, 
         'inviteUser', 
         '7d' // 7 days validity
       );

       // never built from Host or X-Forwarded-* headers: a forged one would send the token to the attacker's host
       const origin = this.allowedOrigins.find(o => o === extra?.headers?.origin) ?? this.allowedOrigins[0];
       const inviteUrl = `${origin}${adminforth.config.baseUrlSlashed}set-password?token=${inviteToken}`;

       const emailSubject = `You're invited to ${brandName}`;
       const emailText = `
         Dear user,
         
         You have been invited to join ${brandName}. To complete your registration and set your password, click the link below:
         
         ${inviteUrl}
         
         If you didn't expect this invitation, please ignore this email.
         Link is valid for 7 days.
         
         Thanks,
         The ${brandName} Team
       `;
       
       const emailHtml = `
         <html>
           <head></head>
           <body>
             <p>Dear user,</p>
             <p>You have been invited to join ${brandName}. To complete your registration and set your password, click the link below:</p>
             <p><a href="${inviteUrl}">Set your password</a></p>
             <p>If you didn't expect this invitation, please ignore this email.</p>
             <p>Link is valid for 7 days.</p>
             <p>Thanks,</p>
             <p>The ${brandName} Team</p>
           </body>
         </html>
       `;

             // Send email
       const result = await this.options.adapter.sendEmail(
         this.options.sendFrom,
         email,
         emailText,
         emailHtml,
         emailSubject
       );

       if (result && result.error) {
         console.error('Failed to send invite email:', result.error);
         return { ok: true, warning: NOT_SENT_WARNING };
       } else {
         console.log('Invite email sent successfully to:', email);
       }

      return { ok: true };
    } catch (error) {
      console.error('Error sending invite email:', error);
      return { ok: true, warning: NOT_SENT_WARNING };
    }
  }

  setupEndpoints(server: IHttpServer) {
    server.endpoint({
      method: 'POST',
      path: `/plugin/${this.pluginInstanceId}/set-password`,
      agent: { hiddenFromAgents: true },
      noAuth: true,
      request_schema: setPasswordBodySchema,
      handler: async ({ body, response }) => {
        const data = body as z.infer<typeof setPasswordBodySchema>;
        const { token, password } = data;

        try {
          const decoded = await this.adminforth.auth.verify(token, 'inviteUser', false);
          if (!decoded || !decoded.inviteEmail) {
            return { error: 'Invalid or expired invitation token', ok: false };
          }
          const { email, recordId } = decoded;

          let userRecord;
          
          if (recordId) {
            userRecord = await this.adminforth.resource(this.authResource.resourceId).get(Filters.EQ(this.primaryKeyColumn.name, recordId));
          }
          
          if (!userRecord && email) {
            const records = await this.adminforth.resource(this.authResource.resourceId).list(
              Filters.EQ(this.options.emailField, email),
              1
            );
            userRecord = records.length > 0 ? records[0] : null;
          }
          if (!userRecord) {
            return { error: 'User not found', ok: false };
          }
          if (decoded.ph !== this.passwordHashDigest(userRecord[this.passwordHashField])) {
            return { error: 'Token has already been used', ok: false };
          }

          if ( this.options.emailConfirmedField && userRecord[this.options.emailConfirmedField] ) {
            return { error: 'Password already set. Invitation link cannot be reused.', ok: false };
          }
          const userEmail = userRecord[this.options.emailField];
          const tokenEmail = email;
          
          if (!userEmail || userEmail.toLowerCase() !== tokenEmail.toLowerCase()) {
            return { error: 'Email mismatch', ok: false };
          }

          const newPasswordHash = await AdminForth.Utils.generatePasswordHash(password);
          
          const userRecordId = userRecord[this.primaryKeyColumn.name];
          
          const updateData: any = { 
            [this.passwordHashField]: newPasswordHash 
          };

          if (this.options.emailConfirmedField && this.emailConfirmedField) {
            updateData[this.emailConfirmedField.name] = true;
          }
          
          await this.adminforth.resource(this.authResource.resourceId).update(userRecordId, updateData);

          console.log('Password set successfully for user:', email);

          return { ok: true };
        } catch (error) {
          console.error('Error setting password:', error);
          return { error: 'Failed to set password', ok: false };
        }
      }
    });

    server.endpoint({
      method: 'POST',
      path: `/plugin/${this.pluginInstanceId}/resend-invite`,
      agent: { hiddenFromAgents: true },
      request_schema: resendInviteBodySchema,
      handler: async ({ body, adminUser, headers, query, cookies, requestUrl, response }) => {
        const data = body as z.infer<typeof resendInviteBodySchema>;
        const { recordId } = data;

        try {
          const resource = this.adminforth.resource(this.authResource.resourceId);
          const filter = Filters.EQ(this.primaryKeyColumn.name, recordId);
          // looked up as the admin, so a user outside their row scope is reported as missing
          const visibleRecord = await resource.asUser(adminUser).get(filter).catch(() => null);
          if (!visibleRecord) {
            return { error: 'User not found', ok: false };
          }
          // the full row: the invite token binds the password hash, which is hidden from the admin
          const userRecord = await resource.get(filter);
          const { allowedActions } = await interpretResource(
            adminUser,
            this.authResource,
            // an edit check may read newRecord, no field is changed here
            { oldRecord: userRecord, newRecord: {}, pk: recordId },
            ActionCheckSource.EditRequest,
            this.adminforth
          );
          if (allowedActions[AllowedActionsEnum.edit] !== true) {
            return { error: 'You are not allowed to resend the invitation to this user', ok: false };
          }

          // Simulate the afterSave hook call to resend invite
          await this.sendInviteEmail({
            recordId,
            resource: this.authResource,
            record: userRecord,
            adminUser,
            adminforth: this.adminforth,
            extra: { body, query, headers, cookies, requestUrl, response },
          });

          return { ok: true };
        } catch (error) {
          console.error('Error resending invite:', error);
          return { error: 'Failed to resend invitation', ok: false };
        }
      }
    });
  }
}