import { NestFactory } from '@nestjs/core';
import { AppModule } from './dist/app.module.js';
import { RolesService } from './dist/roles/roles.service.js';
import { UsersService } from './dist/users/users.service.js';
import { UserRolesService } from './dist/user-roles/user-roles.service.js';

const password = process.env.DSS_TEST_PASSWORD;
if (!password || password.length < 32) throw new Error('A temporary fixture password is required');

const context = await NestFactory.createApplicationContext(AppModule, { logger: ['error'] });
try {
  const roles = context.get(RolesService);
  const users = context.get(UsersService);
  const assignments = context.get(UserRolesService);
  for (const [index, roleName, username] of [[1, 'ADMIN', 'checkadmin'], [2, 'CLIENTE', 'checkclient']]) {
    const role = await roles.create({ rol: roleName });
    const user = await users.create({
      cedula: `100000000${index}`, telefono: `090000000${index}`,
      nombres: 'Fixture', apellidos: roleName, fechaNacimiento: '1990-01-01',
      username, email: `${username}@example.test`, password,
    });
    await assignments.create({ userId: user.id, roleId: role.id });
  }
  console.log('Created two synthetic AUTH accounts');
} finally {
  await context.close();
}
