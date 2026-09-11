import { BadRequestException, Injectable } from '@nestjs/common';
import Ajv2020, { type ValidateFunction } from 'ajv/dist/2020';

/**
 * Validate simple-mode conditions against `contracts/policy/conditions.schema.json` —
 * the same file the console's policy editor and the Rego model are written around.
 *
 * Loading the schema rather than restating it matters more here than usual: a condition
 * the gateway's engine cannot compile does not degrade to a denial, it fails the whole
 * evaluation. The schema already encodes that (it forbids `:` inside a `glob`, which
 * regorus' matcher rejects), and a second hand-written copy would eventually disagree.
 */
const conditionsSchema = require('@confidential-s3/contracts/policy/conditions.schema.json');

@Injectable()
export class ConditionsValidator {
  private readonly validate: ValidateFunction;

  constructor() {
    // `strict: false`: the schema uses `not`/`oneOf` shapes Ajv warns about but handles.
    const ajv = new Ajv2020({ strict: false, allErrors: true });
    this.validate = ajv.compile(conditionsSchema);
  }

  assertValid(conditions: unknown): void {
    if (this.validate(conditions)) return;

    const details = (this.validate.errors ?? [])
      .map((error) => `${error.instancePath || '/'} ${error.message}`)
      .join('; ');
    throw new BadRequestException(`conditions do not match the policy schema: ${details}`);
  }
}
