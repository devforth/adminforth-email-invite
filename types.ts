import type { EmailAdapter } from "adminforth";
import  {type PluginsCommonOptions } from "adminforth";


export interface PluginOptions extends PluginsCommonOptions {
  /**
   * Field name in auth resource which contains email
   */
  emailField: string;

  /**
   * From which email to send invite emails
   * e.g. no-reply@example.com
   */
  sendFrom: string;

  /**
   * Field name in auth resource which contains password
   */
  passwordField: string;

  /**
   * Email adapter to use for sending emails
   */
  adapter: EmailAdapter;

  /**
   * The origin(s) (scheme + host + optional port) of the admin panel that are
   * allowed to appear in invite links, e.g. "https://admin.example.com".
   * The link gets the origin the admin is on when it is one of these, otherwise the first one.
   */
  expectedOrigin: string | string[];

  /**
   * Field name in auth resource which stores email confirmation status
   * If provided, email will be marked as confirmed when user sets password via invite
   * e.g. 'email_confirmed'
   */
  emailConfirmedField?: string;
}
